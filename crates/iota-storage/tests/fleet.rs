//! Device identity, freshness and retirement contracts.
use iota_storage::{
    SqliteSiteStore, StorageError,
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
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    let hash = [7; 32];
    let mut fleet = store.fleet("lab");
    fleet.manage(&register(), Some(&hash), 0).unwrap();
    assert!(fleet.can_activate("board-01", &hash, 899999).is_ok());
    assert!(fleet.can_activate("board-01", &hash, 900000).is_err());
    assert!(
        fleet
            .activate("board-01", &hash, &certificate(), 900000)
            .is_err()
    );
    assert!(
        store
            .fleet("other")
            .activate("board-01", &hash, &certificate(), 1)
            .is_err()
    );
    let mut fleet = store.fleet("lab");
    fleet
        .manage(
            &Management::Reissue {
                device_id: "board-01".into(),
            },
            Some(&[8; 32]),
            900001,
        )
        .unwrap();
    assert!(
        fleet
            .activate("board-01", &hash, &certificate(), 900002)
            .is_err()
    );
    fleet
        .activate("board-01", &[8; 32], &certificate(), 900002)
        .unwrap();
    assert!(
        fleet
            .activate("board-01", &[8; 32], &certificate(), 900003)
            .is_err()
    );
    fleet
        .device_action("board-01", "first", 2, &DeviceAction::Poll, None, 900004)
        .unwrap();
    for seq in [1, 2] {
        assert!(
            fleet
                .device_action("board-01", "first", seq, &DeviceAction::Poll, None, 900005)
                .is_err()
        );
    }
    assert!(
        fleet
            .device_action("board-01", "first", 3, &DeviceAction::Poll, None, 2000000)
            .is_err()
    );
    assert!(
        fleet
            .verification_key("board-01", "first", 3, 2000000)
            .is_err()
    );
}

#[test]
fn dormant_and_retired_devices_cannot_append_or_reactivate() {
    let mut store = SqliteSiteStore::open_in_memory().unwrap();
    let mut hub = store.load("lab").unwrap();
    let topic = "iota/v1/lab/board-01/manifest";
    let manifest =
        br#"{"revision":1,"points":{"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;
    store
        .fleet("lab")
        .manage(&register(), Some(&[7; 32]), 0)
        .unwrap();
    assert!(matches!(
        store.ingest("lab", &mut hub, 1, topic, manifest),
        Err(StorageError::FleetDenied)
    ));
    assert!(hub.events().is_empty());
    store
        .fleet("lab")
        .activate("board-01", &[7; 32], &certificate(), 1)
        .unwrap();
    store.ingest("lab", &mut hub, 2, topic, manifest).unwrap();
    store
        .fleet("lab")
        .manage(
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
    assert_eq!(hub.events().len(), 1);
    assert_eq!(store.load("lab").unwrap().events().len(), 1);
    assert!(
        store
            .fleet("lab")
            .manage(&register(), Some(&[7; 32]), 5)
            .is_err()
    );
    assert!(
        store
            .fleet("lab")
            .verification_key("board-01", "first", 1, 6)
            .is_err()
    );
}
