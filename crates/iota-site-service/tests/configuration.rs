//! Durable outbox and strict timing checks using a virtual clock.
#[path = "../../iota-storage/tests/common/mod.rs"]
mod common;

use iota_protocol::configuration::*;
use iota_site_service::SiteService;

fn open(db: &common::TestDb, target: &AgentTarget) -> SiteService {
    let mut site = SiteService::open_timescaledb(db.url.clone(), target.site_id.clone()).unwrap();
    site.bind_agent_configuration(Some(target.clone())).unwrap();
    site
}

#[test]
fn configuration_generation_retries_timeout_and_readback_after_restart() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let t = AgentTarget {
        site_id: "lab".into(),
        device_id: "disk".into(),
        agent_id: "q8b".into(),
    };
    let mut site = open(&db, &t);
    let settings = Sampling {
        interval_ms: 1000,
        low_bytes: 1,
        recover_bytes: 2,
    };
    let mut r = ConfigReport {
        target: t.clone(),
        boot_id: 3,
        seq: 1,
        effective: EffectiveConfig {
            revision: 1,
            settings,
            previous: None,
        },
        result: None,
    };
    let store = |s: &mut SiteService, r: &ConfigReport, now| {
        s.record_agent_configuration(r.boot_id, &serde_json::to_vec(r).unwrap(), now)
            .unwrap()
    };
    let mut c = ConfigChange {
        boot_id: 3,
        request_id: "a".into(),
        expected_revision: 1,
        action: ConfigAction::Read {},
    };
    assert!(site.request_agent_configuration("alice", &c, 1000).is_err());
    assert!(store(&mut site, &r, 1000));
    assert!(!store(&mut site, &r, 1001));
    let job = site.request_agent_configuration("alice", &c, 1001).unwrap();
    let claim = |s: &mut SiteService, at| s.next_agent_configuration(3, at).unwrap();
    assert_eq!(claim(&mut site, 1001).as_ref(), Some(&job.request));
    assert!(claim(&mut site, 2000).is_none());
    drop(site);
    let mut site = open(&db, &t);
    assert!(!site.agent_configuration(2001).unwrap().ready);
    assert!(claim(&mut site, 2001).is_none());
    r.seq = 2;
    assert!(store(&mut site, &r, 2001));
    assert_eq!(claim(&mut site, 2001).as_ref(), Some(&job.request));
    let expiry = 1001 + CONFIG_TTL_MS;
    assert!(claim(&mut site, expiry).is_none());
    r.seq = 3;
    r.result = Some(ConfigResult {
        job_id: job.request.job_id,
        accepted: true,
        sample_seq: None,
    });
    assert!(store(&mut site, &r, expiry));
    let done = site
        .request_agent_configuration("alice", &c, expiry)
        .unwrap();
    assert_eq!(done.status, "timeout");
    assert_eq!(done.attempts, 2);
    c.request_id = "b".into();
    c.action = ConfigAction::Sample {};
    let j = site
        .request_agent_configuration("alice", &c, expiry)
        .unwrap();
    assert!(claim(&mut site, expiry).is_some());
    r.seq = 4;
    r.result = Some(ConfigResult {
        job_id: j.request.job_id,
        accepted: true,
        sample_seq: Some(999),
    });
    assert!(store(&mut site, &r, expiry + 1));
    assert_eq!(
        site.agent_configuration(expiry + 1).unwrap().jobs[0].status,
        "pending"
    );
    r.boot_id = 4;
    r.seq = 1;
    r.result = None;
    assert!(store(&mut site, &r, expiry + 2));
    assert_eq!(
        site.agent_configuration(expiry + 2).unwrap().jobs[0].status,
        "session_changed"
    );
    c.request_id = "c".into();
    assert!(
        site.request_agent_configuration("alice", &c, expiry + 3)
            .is_err()
    );
    r.boot_id = 3;
    r.seq = 100;
    assert!(!store(&mut site, &r, expiry + 3));
    assert!(
        !site
            .agent_configuration(expiry + 2 + CONFIG_TTL_MS)
            .unwrap()
            .ready
    );
}
