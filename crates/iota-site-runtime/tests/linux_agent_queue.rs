//! Test durable health receipts against the site worker with a local IPC peer.

#![cfg(unix)]

#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use common::TestDb;
use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use iota_device::{LinuxAgentBinding, LinuxAgentHealth as Health, LinuxAgentIpcFrame as Frame};
use iota_http::{HealthState, shared_service};
use iota_site_runtime::{RunReport, RuntimeError, SiteConfig, SiteProcess};
use iota_site_service::SiteService;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::oneshot,
    task::JoinHandle,
    time::{sleep, timeout},
};

const DEADLINE: Duration = Duration::from_secs(5);

struct Site {
    listener: UnixListener,
    health: HealthState,
    stop: oneshot::Sender<()>,
    task: JoinHandle<Result<RunReport, RuntimeError>>,
}

impl Site {
    fn start(root: &Path, db: &TestDb) -> Self {
        let mut config = SiteConfig::default();
        config.http.bind.set_port(0);
        config.site.database_url = Some(db.url.clone());
        config.linux_agent.enabled = true;
        config.linux_agent.socket_path = root.join("agent.sock");
        config.linux_agent.socket_mode = 0o660;
        config.linux_agent.timeout_ms = 50;
        config.linux_agent.bindings.push(LinuxAgentBinding {
            site_id: config.site.id.clone(),
            agent_id: config.linux_agent.agent_id.clone(),
            device_id: "host-disk".into(),
            points: ["disk_available_bytes".into()].into(),
        });
        let socket = &config.linux_agent.socket_path;
        let listener = UnixListener::bind(socket).unwrap();
        fs::set_permissions(socket, fs::Permissions::from_mode(0o660)).unwrap();
        let service = SiteService::open_timescaledb(&db.url, &config.site.id).unwrap();
        let site = SiteProcess::new(config).unwrap();
        let health = site.health();
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(site.run_until_with_shared_service(
            shared_service(service),
            "test-only",
            async move {
                let _ = stopped.await;
            },
        ));
        Self {
            listener,
            health,
            stop,
            task,
        }
    }

    async fn accept(&self) -> UnixStream {
        timeout(DEADLINE, async {
            let (peer, _) = self.listener.accept().await.unwrap();
            while !self.health.snapshot().is_ready() {
                sleep(Duration::from_millis(5)).await;
            }
            peer
        })
        .await
        .expect("site connected and ready")
    }

    async fn shutdown(self) {
        self.stop.send(()).unwrap();
        timeout(DEADLINE, self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

async fn expect_ack(peer: &mut UnixStream, at: u64, health: Health, boot: u64) {
    let expected = Frame::health_ack(at, health, boot).encode().unwrap();
    let mut received = vec![0; expected.len()];
    timeout(DEADLINE, peer.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, expected);
}

fn alerts(db: &TestDb) -> Vec<(String, i64)> {
    // An independent connection can only observe committed writes.
    db.run(|client| {
        client
            .query(
                "SELECT code, occurred_at_ms FROM site_health_alerts
             WHERE site_id='lab' AND agent_id='host-01'
               AND code IN ('disk_low', 'disk_recovered', 'degraded')
             ORDER BY occurred_at_ms",
                &[],
            )
            .unwrap()
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect()
    })
}

#[tokio::test]
async fn queued_retry_gets_a_new_receipt_but_only_one_durable_row() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let site = Site::start(dir.path(), &db);
    let mut first = site.accept().await;
    // The legacy event is unacknowledged. The first receipt must match the queued event.
    let mut frames = Frame::health(100, Health::Degraded).encode().unwrap();
    frames.extend(
        Frame::queued_health(200, Health::DiskLow, 7)
            .encode()
            .unwrap(),
    );
    first.write_all(&frames).await.unwrap();
    expect_ack(&mut first, 200, Health::DiskLow, 7).await;
    let mut expected = vec![("degraded".into(), 100), ("disk_low".into(), 200)];
    assert_eq!(alerts(&db), expected);
    drop(first);

    // The sender failed before checkpointing the receipt. Its new connection
    // has a different boot ID but the same original event.
    let mut second = site.accept().await;
    for (at, health) in [(200, Health::DiskLow), (300, Health::DiskRecovered)] {
        second
            .write_all(&Frame::queued_health(at, health, 8).encode().unwrap())
            .await
            .unwrap();
        expect_ack(&mut second, at, health, 8).await;
    }
    assert!(site.health.snapshot().is_ready());
    site.shutdown().await;
    expected.push(("disk_recovered".into(), 300));
    assert_eq!(alerts(&db), expected);
}

#[tokio::test]
async fn peer_gone_before_commit_does_not_disable_the_worker_or_duplicate_the_alert() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let site = Site::start(dir.path(), &db);
    let mut first = site.accept().await.into_std().unwrap();
    // A SHARE lock conflicts with INSERT. The receipt has no listener by the
    // time the site worker can persist the alert.
    db.run(|client| {
        use std::io::Write;
        let mut tx = client.transaction().unwrap();
        tx.batch_execute("LOCK TABLE site_health_alerts IN SHARE MODE")
            .unwrap();
        first.set_nonblocking(false).unwrap();
        first.set_write_timeout(Some(DEADLINE)).unwrap();
        first
            .write_all(
                &Frame::queued_health(100, Health::DiskLow, 1)
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        drop(first);
        tx.commit().unwrap();
    });
    let mut second = site.accept().await;
    let expected = vec![("disk_low".into(), 100)];
    assert_eq!(alerts(&db), expected);
    second
        .write_all(
            &Frame::queued_health(100, Health::DiskLow, 2)
                .encode()
                .unwrap(),
        )
        .await
        .unwrap();
    expect_ack(&mut second, 100, Health::DiskLow, 2).await;
    assert!(site.health.snapshot().is_ready());
    site.shutdown().await;
    assert_eq!(alerts(&db), expected);
}

#[tokio::test]
async fn postgres_commit_failure_closes_connection_without_ack_and_lowers_readiness() {
    let Some(db) = TestDb::new_async().await else {
        return;
    };
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let site = Site::start(dir.path(), &db);
    let mut peer = site.accept().await;
    // Defer the rejection until COMMIT, after the worker has verified the row.
    db.run(|client| {
        client
            .batch_execute(
                "CREATE FUNCTION reject_disk_alert() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'injected disk alert commit failure'; END $$;
             CREATE CONSTRAINT TRIGGER fail_disk_alert AFTER INSERT ON site_health_alerts
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.code='disk_low')
             EXECUTE FUNCTION reject_disk_alert();",
            )
            .unwrap();
    });
    peer.write_all(
        &Frame::queued_health(200, Health::DiskLow, 7)
            .encode()
            .unwrap(),
    )
    .await
    .unwrap();
    let received = timeout(DEADLINE, peer.read(&mut [0]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, 0, "worker must close without writing an ACK");
    let status = site.health.snapshot();
    assert!(!status.database_ready);
    assert!(!status.linux_agent_ready);
    assert!(!status.is_ready());
    assert!(status.http_ready);
    site.shutdown().await;
    assert!(alerts(&db).is_empty());
}
