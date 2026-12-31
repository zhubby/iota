//! Environment-gated PostgreSQL Agent configuration contract checks.

mod common;

use iota_protocol::configuration::{
    AgentTarget, ConfigAction, ConfigChange, ConfigReport, EffectiveConfig, Sampling,
};
use iota_storage::PostgresSiteStore;

#[test]
fn postgres_agent_configuration_preserves_boot_revision_and_idempotency() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut store = PostgresSiteStore::from_client(db.client());
    let target = AgentTarget {
        site_id: "lab".into(),
        device_id: "host-01".into(),
        agent_id: "agent-01".into(),
    };
    let initial = ConfigReport {
        target: target.clone(),
        boot_id: 7,
        seq: 1,
        effective: EffectiveConfig {
            revision: 1,
            settings: Sampling {
                interval_ms: 5_000,
                low_bytes: 1_000,
                recover_bytes: 2_000,
            },
            previous: None,
        },
        result: None,
    };
    assert!(
        store
            .record_agent_configuration(&initial, None, 1_000)
            .expect("initial report")
    );
    let view = store
        .agent_configuration(&target, Some(7), 1_001)
        .expect("configuration view");
    assert!(view.ready);
    assert_eq!(view.current, Some(initial.clone()));

    let change = ConfigChange {
        request_id: "config-1".into(),
        boot_id: 7,
        expected_revision: 1,
        action: ConfigAction::Apply {
            settings: Sampling {
                interval_ms: 6_000,
                low_bytes: 1_100,
                recover_bytes: 2_100,
            },
        },
    };
    let job = store
        .request_agent_configuration(&target, "operator", &change, Some(7), 1_002)
        .expect("request configuration");
    let replay = store
        .request_agent_configuration(&target, "operator", &change, Some(7), 1_003)
        .expect("idempotent request replay");
    assert_eq!(replay, job);
    assert_eq!(
        store
            .next_agent_configuration(&target, 7, 1_003)
            .expect("claim")
            .expect("request")
            .job_id,
        job.request.job_id
    );
    assert!(
        store
            .next_agent_configuration(&target, 8, 1_004)
            .expect("old boot claim")
            .is_none()
    );
}
