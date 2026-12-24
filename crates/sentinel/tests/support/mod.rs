//! Shared helpers for integration tests that use a throwaway ClickHouse
//! database.

use sentinel::config::ClickHouseConfig;
use sentinel::store::ClickHouseStore;

/// Drops a test ClickHouse database when it goes out of scope, including
/// when a test panics before its explicit cleanup point.
pub struct TestDatabaseGuard {
    config: ClickHouseConfig,
    database: String,
}

impl TestDatabaseGuard {
    /// Guard `database`; the caller still drops any stale copy before
    /// migrating so a previous failed run does not leak rows into this one.
    pub fn new(config: ClickHouseConfig, database: &str) -> Self {
        assert!(
            database.starts_with("sentinel_")
                && database.len() > "sentinel_".len()
                && database
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_'),
            "test database name must start with sentinel_, be longer than the prefix and contain only [A-Za-z0-9_]; refusing to guard {database:?} (production sentinel database is off limits)"
        );
        Self {
            config,
            database: database.to_owned(),
        }
    }
}

impl Drop for TestDatabaseGuard {
    fn drop(&mut self) {
        let config = self.config.clone();
        let database = self.database.clone();
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                if let Ok(store) = ClickHouseStore::connect(&config).await {
                    let _ = store
                        .bootstrap_client()
                        .query(&format!("DROP DATABASE IF EXISTS {database}"))
                        .execute()
                        .await;
                }
            });
        })
        .join();
    }
}
