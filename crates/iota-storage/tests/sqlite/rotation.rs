//! Recover existing manual assignments without sending retrospective notices.
use super::{schema_objects, temporary_path};
use iota_storage::{SCHEMA_VERSION, SqliteSiteStore};
use rusqlite::Connection;

#[test]
fn v16_handover_migration_rolls_back_and_reopens_without_duplicate_messages() {
    let path = temporary_path();
    let mut store = SqliteSiteStore::open(&path).unwrap();
    store.record_archive_result("lab", 10, false).unwrap();
    drop(store);
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "PRAGMA foreign_keys=ON;
         DROP TRIGGER assignment_handover;
         DROP TRIGGER assignment_origin;
         DROP TABLE security_handovers;
         DROP TABLE security_personal_notifications;
         DROP TABLE security_duty_schedules;
         ALTER TABLE security_incident_assignments DROP COLUMN reason;
         ALTER TABLE security_incident_assignments DROP COLUMN schedule_revision;
         ALTER TABLE security_incident_assignments DROP COLUMN shift_start_ms;
         INSERT INTO security_incident_assignments VALUES
            ('lab',1,1,'lead','duty',11,'first'),
            ('lab',1,2,'lead','other',11,'second'),
            ('lab',1,3,'other',NULL,12,'release');
         UPDATE iota_schema SET version=16;
         CREATE TRIGGER reject_version BEFORE UPDATE ON iota_schema
            BEGIN SELECT RAISE(IGNORE); END;",
    )
    .unwrap();
    let before = schema_objects(&db);
    let version = || {
        db.query_row("SELECT version FROM iota_schema", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert!(SqliteSiteStore::open(&path).is_err());
    assert_eq!(version(), 16);
    assert_eq!(schema_objects(&db), before);
    db.execute_batch("DROP TRIGGER reject_version").unwrap();
    for _ in 0..2 {
        let mut store = SqliteSiteStore::open(&path).unwrap();
        assert_eq!(version(), SCHEMA_VERSION);
        assert_eq!(store.rotate_duty("lab", 20).unwrap(), 0);
        let handovers = store.duty_handovers("lab", None, 10).unwrap().items;
        assert_eq!(handovers.len(), 3);
        for item in &handovers {
            assert_eq!(item.reason, "manual");
            assert_eq!((item.schedule_revision, item.shift_start_ms), (None, None));
        }
        assert_eq!(handovers[0].assignee_id, None);
        assert_eq!(handovers[0].previous_assignee_id.as_deref(), Some("other"));
        assert_eq!(handovers[1].previous_assignee_id.as_deref(), Some("duty"));
        assert_eq!(handovers[2].request_id, "first");
        assert_eq!(handovers[2].previous_assignee_id, None);
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM security_personal_notifications",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert!(
            !db.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .exists([])
                .unwrap()
        );
    }
    drop(db);
    std::fs::remove_file(path).unwrap();
}
