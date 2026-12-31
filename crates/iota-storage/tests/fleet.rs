//! Device identity, freshness and retirement contracts.
mod common;
use iota_storage::{
    FlowCursor, FlowRunState, PostgresSiteStore, StorageError,
    fleet::{Certificate, DeviceAction, Management},
};

fn register() -> Management {
    Management::Register {
        device_id: "board-01".into(),
        group: "pilot".into(),
        arch: "aarch64".into(),
    }
}
fn certificate() -> Certificate {
    Certificate {
        serial: "first".into(),
        pubkey: "public-key".into(),
        until: 2_000_000,
    }
}

#[test]
fn activation_expires_and_is_consumed_only_by_the_bound_device() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let hash = [7; 32];
    store
        .fleet_manage("lab", &register(), Some(&hash), 0)
        .unwrap();
    assert!(
        store
            .fleet_can_activate("lab", "board-01", &hash, 899999)
            .is_ok()
    );
    assert!(
        store
            .fleet_can_activate("lab", "board-01", &hash, 900000)
            .is_err()
    );
    assert!(
        store
            .fleet_activate("lab", "board-01", &hash, &certificate(), 900000)
            .is_err()
    );
    assert!(
        store
            .fleet_activate("other", "board-01", &hash, &certificate(), 1)
            .is_err()
    );
    store
        .fleet_manage(
            "lab",
            &Management::Reissue {
                device_id: "board-01".into(),
            },
            Some(&[8; 32]),
            900001,
        )
        .unwrap();
    assert!(
        store
            .fleet_activate("lab", "board-01", &hash, &certificate(), 900002)
            .is_err()
    );
    store
        .fleet_activate("lab", "board-01", &[8; 32], &certificate(), 900002)
        .unwrap();
    assert!(
        store
            .fleet_activate("lab", "board-01", &[8; 32], &certificate(), 900003)
            .is_err()
    );
    store
        .fleet_device_action(
            "lab",
            "board-01",
            "first",
            2,
            &DeviceAction::Poll,
            None,
            900004,
        )
        .unwrap();
    for seq in [1, 2] {
        assert!(
            store
                .fleet_device_action(
                    "lab",
                    "board-01",
                    "first",
                    seq,
                    &DeviceAction::Poll,
                    None,
                    900005
                )
                .is_err()
        );
    }
    assert!(
        store
            .fleet_device_action(
                "lab",
                "board-01",
                "first",
                3,
                &DeviceAction::Poll,
                None,
                2000000
            )
            .is_err()
    );
    assert!(
        store
            .fleet_verification_key("lab", "board-01", "first", 3, 2000000)
            .is_err()
    );
}

#[test]
fn dormant_and_retired_devices_cannot_append_or_reactivate() {
    let Some(fixture) = common::TestDb::new() else {
        return;
    };
    fixture.init();
    let mut store = PostgresSiteStore::from_client(fixture.client());
    let mut hub = store.load("lab").unwrap();
    let topic = "iota/v1/lab/board-01/manifest";
    let manifest =
        br#"{"revision":1,"points":{"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;
    store
        .fleet_manage("lab", &register(), Some(&[7; 32]), 0)
        .unwrap();
    assert!(matches!(
        store.ingest("lab", &mut hub, 1, topic, manifest),
        Err(StorageError::FleetDenied)
    ));
    assert!(hub.events().is_empty());
    store
        .fleet_activate("lab", "board-01", &[7; 32], &certificate(), 1)
        .unwrap();
    store.ingest("lab", &mut hub, 2, topic, manifest).unwrap();
    store
        .fleet_manage(
            "lab",
            &Management::Retire {
                device_id: "board-01".into(),
            },
            None,
            3,
        )
        .unwrap();
    assert!(matches!(
        store.ingest(
            "lab",
            &mut hub,
            4,
            "iota/v1/lab/board-01/availability",
            br#"{"online":true,"boot_id":1}"#
        ),
        Err(StorageError::FleetDenied)
    ));
    let cursor = FlowCursor {
        site_id: "lab".into(),
        flow_id: "cooling".into(),
        revision: 1,
        run_id: "after-retirement".into(),
        last_event_id: 2,
        state: FlowRunState::Running,
    };
    let boundary = store.persisted("lab").unwrap();
    let event = hub
        .clone()
        .ingest(
            4,
            "iota/v1/lab/board-01/availability",
            br#"{"online":true,"boot_id":1}"#,
        )
        .unwrap();
    assert!(matches!(
        store.commit_flow_checkpoint("lab", &cursor, &[event]),
        Err(StorageError::FleetDenied)
    ));
    assert!(
        store
            .load_flow_cursor("lab", "cooling", 1, "after-retirement")
            .unwrap()
            .is_none()
    );
    assert_eq!(store.persisted("lab").unwrap(), boundary);
    // Retiring a device does not invalidate the historical projection.
    assert_eq!(store.replace("lab", &boundary).unwrap().events().len(), 1);
    assert_eq!(hub.events().len(), 1);
    assert_eq!(store.load("lab").unwrap().events().len(), 1);
    assert!(
        store
            .fleet_manage("lab", &register(), Some(&[7; 32]), 5)
            .is_err()
    );
    assert!(
        store
            .fleet_verification_key("lab", "board-01", "first", 1, 6)
            .is_err()
    );
}

#[test]
fn concurrent_activation_binds_only_the_winning_certificate_across_restart() {
    use std::sync::{Arc, Barrier};
    use std::thread;
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let code = [8; 32];
    let mut store = PostgresSiteStore::from_client(db.client());
    store
        .fleet_manage("lab", &register(), Some(&code), 0)
        .unwrap();
    drop(store);
    let barrier = Arc::new(Barrier::new(2));
    let workers = ["one", "two"].map(|serial| {
        let mut worker = PostgresSiteStore::from_client(db.client());
        let barrier = Arc::clone(&barrier);
        thread::spawn(move || {
            let cert = Certificate {
                serial: serial.into(),
                pubkey: format!("key-{serial}"),
                ..certificate()
            };
            barrier.wait();
            worker
                .fleet_activate("lab", "board-01", &code, &cert, 1)
                .map(|()| cert)
        })
    });
    let [first, second] = workers.map(|worker| worker.join().unwrap());
    let winner = match (first, second) {
        (Ok(winner), Err(StorageError::FleetDenied))
        | (Err(StorageError::FleetDenied), Ok(winner)) => winner,
        _ => panic!("activation must have one winner"),
    };
    let mut reopened = PostgresSiteStore::from_client(db.client());
    assert_eq!(
        reopened
            .fleet_verification_key("lab", "board-01", &winner.serial, 1, 2)
            .unwrap(),
        winner.pubkey
    );
    assert!(matches!(
        reopened.fleet_verification_key("other", "board-01", &winner.serial, 1, 2),
        Err(StorageError::FleetDenied)
    ));
    let view = reopened.fleet_view("lab").unwrap();
    assert_eq!(view["history"].as_array().unwrap().len(), 2);
    assert_eq!(view["history"][0]["action"], "activate");
    assert_eq!(view["history"][0]["detail"], winner.serial);
}
