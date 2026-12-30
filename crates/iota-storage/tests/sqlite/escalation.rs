//! Exercise the v15 window-keyed outbox, including held and leased rounds.
use super::{schema_objects, temporary_path};
use iota_storage::{AlertAction, AlertChange, SqliteSiteStore};
use rusqlite::Connection;

#[test]
fn v15_migration_is_atomic_and_preserves_deadlines_dead_letters_retries_and_leases() {
    let path = temporary_path();
    drop(SqliteSiteStore::open(&path).unwrap());
    let db = Connection::open(&path).unwrap();
    // Retain the unrelated site tables, but use the old primary keys and
    // foreign keys for all three tables rebuilt by the migration.
    db.execute_batch(
        "PRAGMA foreign_keys=ON;
         DROP TRIGGER incident_deadlines;
         DROP TABLE http_auth_notifications;
         DROP TABLE notification_retries;
         DROP TABLE notification_dead_letters;
         DROP TABLE security_incident_assignments;
         DROP TABLE security_escalation_events;
         DROP TABLE security_escalation_policy;
         DROP INDEX incidents_opened;
         ALTER TABLE security_incidents DROP COLUMN opened_at_ms;
         ALTER TABLE security_incidents DROP COLUMN resolution_secs;
         CREATE TABLE notification_dead_letters(
            id INTEGER PRIMARY KEY AUTOINCREMENT, site_id TEXT NOT NULL,
            incident_id INTEGER NOT NULL, first_at_ms INTEGER NOT NULL,
            triggered_at_ms INTEGER NOT NULL, dead_at_ms INTEGER NOT NULL,
            attempts INTEGER NOT NULL, reason TEXT NOT NULL,
            UNIQUE(site_id,id), UNIQUE(site_id,first_at_ms,attempts),
            FOREIGN KEY(site_id,incident_id) REFERENCES security_incidents(site_id,id));
         CREATE TABLE notification_retries(
            site_id TEXT NOT NULL, dead_letter_id INTEGER NOT NULL, actor_id TEXT NOT NULL,
            recorded_at_ms INTEGER NOT NULL, request_id TEXT NOT NULL,
            PRIMARY KEY(site_id,dead_letter_id), UNIQUE(site_id,request_id),
            FOREIGN KEY(site_id,dead_letter_id) REFERENCES notification_dead_letters(site_id,id)
         ) WITHOUT ROWID;
         CREATE TABLE http_auth_notifications(
            site_id TEXT NOT NULL, first_at_ms INTEGER NOT NULL, destination TEXT NOT NULL,
            triggered_at_ms INTEGER NOT NULL, due_at_ms INTEGER NOT NULL, attempts INTEGER NOT NULL,
            leased INTEGER NOT NULL, dead_letter_id INTEGER REFERENCES notification_dead_letters(id),
            round_start INTEGER NOT NULL, final_lease INTEGER NOT NULL,
            PRIMARY KEY(site_id,first_at_ms),
            FOREIGN KEY(site_id,first_at_ms) REFERENCES http_auth_history(site_id,first_at_ms)
         ) WITHOUT ROWID;
         CREATE TRIGGER incident_deadlines AFTER INSERT ON security_incidents
         BEGIN
            UPDATE security_incidents SET
              severity=CASE WHEN NEW.kind='auth_failure' THEN 'high' ELSE 'warning' END,
              ack_due_at_ms=NEW.last_at_ms+CASE WHEN NEW.kind='auth_failure' THEN 300000 ELSE 900000 END
              WHERE id=NEW.id;
            UPDATE security_incidents SET next_escalation_at_ms=ack_due_at_ms WHERE id=NEW.id;
         END;
         INSERT INTO http_auth_history VALUES('lab',10,20,2,60,2,'[]',2);
         UPDATE http_auth_history SET failures=3,last_at_ms=30,other_failures=3 WHERE site_id='lab';
         INSERT INTO http_auth_history VALUES('lab',60010,60012,2,60,2,'[]',2);
         INSERT INTO security_incidents(site_id,kind,reference,first_at_ms,last_at_ms,occurrences)
             VALUES('lab','notification_failure',10,40,50,2);
         UPDATE security_incidents SET severity='critical' WHERE id=3;
         INSERT INTO notification_dead_letters VALUES
            (7,'lab',3,10,20,40,1,'delivery_failed'),
            (8,'lab',3,10,20,50,2,'delivery_failed');
         INSERT INTO notification_retries VALUES('lab',7,'ops',45,'old-release');
         INSERT INTO http_auth_notifications VALUES
            ('lab',10,lower(hex(zeroblob(32))),20,60050,2,0,8,1,0),
            ('lab',60010,lower(hex(zeroblob(32))),60012,120012,1,1,NULL,0,1);
         UPDATE iota_schema SET version=15;
         CREATE TRIGGER reject_version BEFORE UPDATE ON iota_schema
            BEGIN SELECT RAISE(IGNORE); END;"
    ).unwrap();

    let before = schema_objects(&db);
    let version = || {
        db.query_row("SELECT version FROM iota_schema", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    let queue = || {
        db.query_row(
            "SELECT count(*),sum(attempts),sum(final_lease),sum(dead_letter_id),sum(round_start)
         FROM http_auth_notifications",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            },
        )
        .unwrap()
    };
    assert!(SqliteSiteStore::open(&path).is_err());
    assert_eq!(version(), 15);
    assert_eq!(schema_objects(&db), before);
    assert_eq!(queue(), (2, 3, 1, 8, 1));
    assert!(
        db.prepare("SELECT opened_at_ms FROM security_incidents")
            .is_err()
    );
    db.execute_batch("DROP TRIGGER reject_version").unwrap();

    let mut store = SqliteSiteStore::open(&path).unwrap();
    assert_eq!(version(), iota_storage::SCHEMA_VERSION);
    assert_eq!(queue(), (2, 3, 1, 8, 1));
    assert!(
        !db.prepare("PRAGMA foreign_key_check")
            .unwrap()
            .exists([])
            .unwrap()
    );
    let dest = "0".repeat(64);
    let events = store
        .security_incidents("lab", None, None, 10)
        .unwrap()
        .items;
    let auth = events
        .iter()
        .find(|e| e.kind == "auth_failure" && e.first_at_ms == 10)
        .unwrap();
    assert_eq!(
        (auth.opened_at_ms, auth.last_at_ms, auth.ack_due_at_ms),
        (20, 30, 300020)
    );
    assert_eq!(
        (auth.assignment_revision, auth.assignee_id.as_ref()),
        (0, None)
    );
    let status = store.security_status("lab", Some(&dest), 60013).unwrap();
    assert!(!status.escalation.notify);
    assert_eq!(
        (
            status.queue.dead_letters,
            status.queue.in_flight,
            status.queue.next_due_at_ms
        ),
        (1, 1, Some(120012))
    );
    let replay = store
        .retry_notification("lab", 7, Some(&dest), "old-release", "ops", 60013)
        .unwrap();
    assert_eq!((replay.incident_id, replay.recorded_at_ms), (3, 45));
    let held = store
        .notification_dead_letters("lab", Some(&dest), None, 10)
        .unwrap();
    assert_eq!(held.items.len(), 1);
    assert_eq!(
        (
            held.items[0].id,
            held.items[0].attempts,
            held.items[0].escalation_stage.as_ref()
        ),
        (8, 2, None)
    );
    store
        .retry_notification("lab", 8, Some(&dest), "resume", "ops", 60014)
        .unwrap();
    let job = store
        .claim_auth_notification("lab", &dest, 60014)
        .unwrap()
        .unwrap();
    assert_eq!(job.first_at_ms, 10);
    assert!(job.escalation().is_none());
    store.finish_auth_notification(job, true).unwrap();
    store
        .handle_security_incident(
            "lab",
            auth.id,
            &AlertChange {
                action: AlertAction::Acknowledge,
                expected_revision: 0,
                request_id: "ack-old".into(),
                note: String::new(),
            },
            "ops",
            60015,
        )
        .unwrap();
    drop(store);
    let store = SqliteSiteStore::open(&path).unwrap();
    let events = store
        .security_incidents("lab", None, None, 10)
        .unwrap()
        .items;
    assert_eq!(
        events
            .iter()
            .find(|e| e.id == auth.id)
            .unwrap()
            .resolution_due_at_ms,
        Some(3660015)
    );
    assert_eq!(store.expire_notification_leases("lab", 120011).unwrap(), 0);
    assert_eq!(store.expire_notification_leases("lab", 120012).unwrap(), 1);
    let held = store
        .notification_dead_letters("lab", Some(&dest), None, 10)
        .unwrap();
    assert_eq!(held.items.len(), 1);
    assert_eq!(
        (held.items[0].id, held.items[0].reason.as_str()),
        (9, "lease_expired")
    );
    drop((store, db));
    std::fs::remove_file(path).unwrap();
}
