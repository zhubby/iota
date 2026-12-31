//! Fault injection for transactional contract tests.
use super::common::TestDb;

/// Install a trigger function in this test's schema. A BEFORE trigger that
/// returns NULL makes PostgreSQL skip the write without raising a SQL error.
pub fn client(db: &TestDb) -> postgres::Client {
    let mut client = db.client();
    client
        .batch_execute(
            "CREATE FUNCTION skip_write() RETURNS TRIGGER LANGUAGE plpgsql
             AS $$ BEGIN RETURN NULL; END $$;",
        )
        .unwrap();
    client
}
