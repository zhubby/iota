//! Site hub contract tests.

use iota_site::{PERSISTED_SITE_VERSION, PersistedSite, SiteError, SiteEventKind, SiteHub};

const MANIFEST: &str = r#"{"revision":1,"points":{"power":{"type":"boolean","access":"rw"},"rpm":{"type":"number","unit":"rpm","min":0,"access":"r"}}}"#;

fn manifest_topic() -> &'static str {
    "iota/v1/lab/fan-01/manifest"
}

fn availability_topic() -> &'static str {
    "iota/v1/lab/fan-01/availability"
}

fn report_topic() -> &'static str {
    "iota/v1/lab/fan-01/report"
}

fn command_topic() -> &'static str {
    "iota/v1/lab/fan-01/command"
}

fn ack_topic() -> &'static str {
    "iota/v1/lab/fan-01/ack"
}

fn report(seq: u64, power: bool, rpm: u64) -> String {
    format!(
        r#"{{"boot_id":8,"seq":{seq},"revision":1,"sampled_at_ms":1790000000000,"values":{{"power":{power},"rpm":{rpm}}}}}"#
    )
}

#[test]
fn accepted_events_have_stable_ids_and_read_only_snapshot() {
    let mut hub = SiteHub::new();
    let first = hub
        .ingest(100, manifest_topic(), MANIFEST.as_bytes())
        .unwrap();
    assert_eq!(first.event_id, 1);
    assert_eq!(first.kind, SiteEventKind::Manifest);
    hub.ingest(110, availability_topic(), br#"{"boot_id":8,"online":true}"#)
        .unwrap();
    hub.ingest(120, report_topic(), report(1, false, 0).as_bytes())
        .unwrap();

    let snapshot = hub.snapshot();
    assert_eq!(snapshot.last_event_id, 3);
    assert_eq!(snapshot.devices.len(), 1);
    assert_eq!(snapshot.devices[0].device_id, "fan-01");
    assert_eq!(snapshot.devices[0].boot_id, Some(8));
    assert_eq!(snapshot.devices[0].last_seq, Some(1));
    assert!(snapshot.devices[0].online);
}

#[test]
fn last_report_survives_disconnect_but_never_crosses_generations() {
    let mut hub = SiteHub::new();
    hub.ingest(100, manifest_topic(), MANIFEST.as_bytes())
        .unwrap();
    hub.ingest(110, availability_topic(), br#"{"boot_id":8,"online":true}"#)
        .unwrap();
    hub.ingest(120, report_topic(), report(1, true, 900).as_bytes())
        .unwrap();
    hub.ingest(130, report_topic(), report(2, false, 0).as_bytes())
        .unwrap();
    let latest = hub.snapshot();
    let sample = latest.devices[0].last_report.as_ref().unwrap();
    assert_eq!(sample.seq, 2);
    assert_eq!(sample.values["power"], false);
    assert_eq!(sample.values["rpm"], 0);

    for seq in [1, 2] {
        assert!(matches!(
            hub.ingest(140, report_topic(), report(seq, true, 950).as_bytes()),
            Err(SiteError::Registry(_))
        ));
        assert_eq!(hub.snapshot(), latest);
    }
    hub.ingest(
        150,
        availability_topic(),
        br#"{"boot_id":8,"online":false}"#,
    )
    .unwrap();
    let offline = hub.snapshot();
    assert!(!offline.devices[0].online);
    assert_eq!(offline.devices[0].last_report.as_ref(), Some(sample));

    hub.ingest(160, availability_topic(), br#"{"boot_id":9,"online":true}"#)
        .unwrap();
    assert!(matches!(
        hub.ingest(170, report_topic(), report(3, true, 950).as_bytes()),
        Err(SiteError::Registry(_))
    ));
    let reconnected = hub.snapshot();
    assert_eq!(reconnected.devices[0].boot_id, Some(9));
    assert_eq!(reconnected.devices[0].last_seq, None);
    assert_eq!(reconnected.devices[0].last_report, None);
}

#[test]
fn rejected_input_does_not_advance_event_or_registry_state() {
    let mut hub = SiteHub::new();
    hub.ingest(100, manifest_topic(), MANIFEST.as_bytes())
        .unwrap();
    let before = hub.snapshot();
    let result = hub.ingest(110, report_topic(), report(1, false, 0).as_bytes());
    assert!(matches!(result, Err(SiteError::Registry(_))));
    assert_eq!(hub.events().len(), 1);
    assert_eq!(hub.snapshot(), before);
}

#[test]
fn command_ack_and_readback_are_projected_as_confirmed() {
    let mut hub = SiteHub::new();
    hub.ingest(100, manifest_topic(), MANIFEST.as_bytes())
        .unwrap();
    hub.ingest(110, availability_topic(), br#"{"boot_id":8,"online":true}"#)
        .unwrap();
    hub.ingest(120, report_topic(), report(1, false, 0).as_bytes())
        .unwrap();
    hub.ingest(
        130,
        command_topic(),
        br#"{"boot_id":8,"revision":1,"command_id":"cmd-1","point":"power","value":true,"expires_at_ms":1790000035000}"#,
    )
    .unwrap();
    hub.ingest(
        140,
        ack_topic(),
        br#"{"boot_id":8,"command_id":"cmd-1","status":"applied","report_seq":2}"#,
    )
    .unwrap();
    hub.ingest(150, report_topic(), report(2, true, 600).as_bytes())
        .unwrap();

    let command = &hub.snapshot().devices[0].commands[0];
    assert_eq!(command.command_id, "cmd-1");
    assert_eq!(command.state, "confirmed");
    assert_eq!(command.ack_status.as_deref(), Some("applied"));
    assert_eq!(command.ack_report_seq, Some(2));
    assert_eq!(command.readback_seq, Some(2));
}

#[test]
fn persisted_events_restore_the_same_projection_and_reject_bad_boundaries() {
    let mut hub = SiteHub::new();
    hub.ingest(100, manifest_topic(), MANIFEST.as_bytes())
        .unwrap();
    hub.ingest(110, availability_topic(), br#"{"boot_id":8,"online":true}"#)
        .unwrap();
    hub.ingest(120, report_topic(), report(1, false, 0).as_bytes())
        .unwrap();
    let persisted = hub.persisted();
    let encoded = serde_json::to_vec(&persisted).unwrap();
    let decoded: PersistedSite = serde_json::from_slice(&encoded).unwrap();
    let restored = SiteHub::restore(decoded).unwrap();
    assert_eq!(restored.snapshot(), hub.snapshot());
    assert_eq!(restored.events(), hub.events());

    let bad_version = PersistedSite {
        version: PERSISTED_SITE_VERSION + 1,
        events: persisted.events,
    };
    assert_eq!(
        SiteHub::restore(bad_version),
        Err(SiteError::UnsupportedVersion(PERSISTED_SITE_VERSION + 1))
    );
}

#[test]
fn clock_regression_is_rejected_before_mutation() {
    let mut hub = SiteHub::new();
    hub.ingest(100, manifest_topic(), MANIFEST.as_bytes())
        .unwrap();
    let before = hub.persisted();
    assert_eq!(
        hub.ingest(99, manifest_topic(), MANIFEST.as_bytes()),
        Err(SiteError::ClockRegression {
            previous: 100,
            incoming: 99,
        })
    );
    assert_eq!(hub.persisted(), before);
}
