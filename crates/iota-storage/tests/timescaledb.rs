//! Environment-gated PostgreSQL/TimescaleDB empty-schema integration checks.

mod common;

use iota_storage::{TimescaleDbHealth, TimescaleDbStore};

#[test]
fn timescaledb_empty_schema_bootstraps_and_reads_back_health() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    let config = db.config();
    let mut store = TimescaleDbStore::connect(&config)
        .unwrap_or_else(|_| panic!("TimescaleDB bootstrap failed"));
    let first = store
        .health()
        .unwrap_or_else(|_| panic!("TimescaleDB health read-back failed"));
    assert_health(&first);

    let mut reopened = TimescaleDbStore::connect(&config)
        .unwrap_or_else(|_| panic!("TimescaleDB repeated bootstrap failed"));
    let second = reopened
        .health()
        .unwrap_or_else(|_| panic!("TimescaleDB repeated health read-back failed"));
    assert_eq!(first, second);
}

fn assert_health(health: &TimescaleDbHealth) {
    assert!(!health.server_version.is_empty());
    assert!(!health.timescaledb_version.is_empty());
    assert_eq!(
        health.schema_version,
        iota_storage::TIMESCALE_SCHEMA_VERSION
    );
    assert!(health.hypertables_ready);
}

#[test]
fn incompatible_or_ambiguous_versions_fail_before_creating_application_tables() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    let mut sql = db.client();
    sql.batch_execute("CREATE TABLE iota_schema(singleton boolean, version bigint)")
        .unwrap();
    for values in [
        "(true, 0)",
        "(true, 9223372036854775807)",
        "(false, 1)",
        "(true, 1), (true, 1)",
    ] {
        sql.batch_execute(&format!(
            "TRUNCATE iota_schema; INSERT INTO iota_schema VALUES {values}"
        ))
        .unwrap();
        assert!(matches!(
            TimescaleDbStore::connect(&db.config()),
            Err(iota_storage::TimescaleDbError::UnsupportedSchema(_)
                | iota_storage::TimescaleDbError::InvalidSchema(_))
        ));
        assert_eq!(sql.query_one("SELECT count(*) FROM information_schema.tables WHERE table_schema=current_schema()", &[]).unwrap().get::<_, i64>(0), 1);
    }
}

#[test]
fn bootstrap_rolls_back_all_objects_when_an_existing_table_is_incompatible() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    let mut sql = db.client();
    sql.batch_execute("CREATE TABLE operation_audit (sentinel text); INSERT INTO operation_audit VALUES ('preserve')").unwrap();
    assert!(TimescaleDbStore::connect(&db.config()).is_err());
    assert_eq!(
        sql.query_one("SELECT sentinel FROM operation_audit", &[])
            .unwrap()
            .get::<_, String>(0),
        "preserve"
    );
    assert_eq!(
        sql.query_one(
            "SELECT count(*) FROM information_schema.tables WHERE table_schema=current_schema()",
            &[]
        )
        .unwrap()
        .get::<_, i64>(0),
        1
    );
    sql.batch_execute("DROP TABLE operation_audit").unwrap();
    let mut store = TimescaleDbStore::connect(&db.config()).unwrap();
    assert_health(&store.health().unwrap());
}

#[test]
fn continuous_aggregate_refresh_preserves_point_boundaries_and_late_samples() {
    let Some(db) = common::TestDb::new() else {
        return;
    };
    db.init();
    let mut client = db.client();
    // This projection exists only in the disposable schema. Production rules
    // continue to consume individual validated reports.
    client
        .batch_execute(
            "CREATE MATERIALIZED VIEW sample_minutes
         WITH (timescaledb.continuous) AS
         SELECT site_id, device_id, point, time_bucket('1 minute', observed_at) AS bucket,
                count(value) AS samples, avg(value) AS mean
         FROM telemetry_samples GROUP BY site_id, device_id, point, bucket WITH NO DATA;
         INSERT INTO telemetry_samples
             (site_id,device_id,point,observed_at,observed_at_ms,value,payload)
         SELECT site,device,metric,to_timestamp(ms / 1000.0),ms,v,'{}'
         FROM (VALUES ('lab','fan','rpm',0,10), ('lab','fan','rpm',59999,20),
                      ('lab','fan','rpm',60000,70), ('lab','other','rpm',5,99),
                      ('lab','fan','power',5,99), ('other','fan','rpm',5,99))
              AS data(site,device,metric,ms,v);",
        )
        .unwrap();
    let refresh = "CALL refresh_continuous_aggregate('sample_minutes', TIMESTAMPTZ 'epoch',
                 TIMESTAMPTZ '1970-01-01 00:02:00+00')";
    let values = "SELECT samples,mean FROM sample_minutes
                  WHERE site_id='lab' AND device_id='fan' AND point='rpm' ORDER BY bucket";
    client.batch_execute(refresh).unwrap();
    let rows = client.query(values, &[]).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<_, i64>(0), 2);
    assert_eq!(rows[0].get::<_, f64>(1), 15.0);
    assert_eq!(rows[1].get::<_, f64>(1), 70.0);
    client
        .batch_execute(
            "INSERT INTO telemetry_samples VALUES
        ('lab','fan','rpm',to_timestamp(30),30000,60,'{}')",
        )
        .unwrap();
    client.batch_execute(refresh).unwrap();
    let rows = client.query(values, &[]).unwrap();
    assert_eq!(rows[0].get::<_, i64>(0), 3);
    assert_eq!(rows[0].get::<_, f64>(1), 30.0);
    assert_eq!(rows[1].get::<_, i64>(0), 1);
}
