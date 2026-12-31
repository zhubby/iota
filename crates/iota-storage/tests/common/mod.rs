//! Isolate integration tests within an explicitly disposable TimescaleDB database.
use std::sync::atomic::{AtomicUsize, Ordering};

use iota_storage::{TimescaleDbConfig, TimescaleDbStore};
use postgres::{Client, NoTls};

pub struct TestDb {
    pub url: String,
    schema: String,
    owner: Option<Client>,
}

// Each test binary includes only the helpers it needs.
#[allow(dead_code)]
impl TestDb {
    pub fn new() -> Option<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let url = std::env::var("IOTA_TIMESCALE_TEST_URL").ok()?;
        let mut owner = Client::connect(&url, NoTls).expect("connect to disposable TimescaleDB");
        let schema = format!(
            "iota_test_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        owner
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .unwrap();
        let separator = if url.contains('?') { '&' } else { '?' };
        Some(Self {
            url: format!("{url}{separator}options=-csearch_path%3D{schema},public"),
            schema,
            owner: Some(owner),
        })
    }

    pub async fn new_async() -> Option<Self> {
        tokio::task::spawn_blocking(Self::new).await.unwrap()
    }

    pub fn run<T: Send>(&self, operation: impl FnOnce(&mut Client) -> T + Send) -> T {
        let url = &self.url;
        blocking(|| operation(&mut Client::connect(url, NoTls).unwrap()))
    }

    pub fn client(&self) -> Client {
        Client::connect(&self.url, NoTls).unwrap()
    }

    pub fn config(&self) -> TimescaleDbConfig {
        TimescaleDbConfig::new(self.url.clone()).unwrap()
    }

    pub fn init(&self) {
        let config = self.config();
        blocking(|| drop(TimescaleDbStore::connect(&config).unwrap()));
    }
}

// The synchronous PostgreSQL driver owns a runtime, including during drop.
fn blocking<T: Send>(operation: impl FnOnce() -> T + Send) -> T {
    if tokio::runtime::Handle::try_current().is_err() {
        return operation();
    }
    std::thread::scope(|scope| {
        scope
            .spawn(operation)
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

impl Drop for TestDb {
    fn drop(&mut self) {
        if let Some(mut owner) = self.owner.take() {
            let sql = format!("DROP SCHEMA {} CASCADE", self.schema);
            blocking(move || {
                if let Err(error) = owner.batch_execute(&sql) {
                    eprintln!("test schema cleanup failed: {error}");
                }
            });
        }
    }
}
