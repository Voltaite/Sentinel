//! GeoIP integration test with a real MaxMind-format database.
//!
//! The unit tests cover the directory scan, the merge and fallback logic and
//! the expiry boundary with fake records; only a real `.mmdb` proves that the
//! `geoip2::City` and `geoip2::Asn` decoders match the files MaxMind and DB-IP
//! ship. The test is skipped (not failed) when the variables are unset, so
//! `cargo test` works on a machine without a database. `scripts/ci.sh geoip`
//! runs it when `SENTINEL_GEOIP_TEST_DIR` points at a directory:
//!
//! ```text
//! SENTINEL_GEOIP_TEST_CITY_MMDB=/tmp/geoip/dbip-city-lite.mmdb \
//! SENTINEL_GEOIP_TEST_ASN_MMDB=/tmp/geoip/dbip-asn-lite.mmdb \
//! SENTINEL_GEOIP_TEST_IP=8.8.8.8 \
//! cargo test -p sentinel --test geoip_mmdb -- --nocapture
//! ```
//!
//! `SENTINEL_GEOIP_TEST_IP` defaults to `8.8.8.8`; the address must be covered
//! by the database and is expected to resolve to a country and an ASN.

use std::path::PathBuf;

use sentinel::config::GeoIpConfig;
use sentinel::enrich::GeoIpStore;
use sentinel::store::SqliteStore;

fn from_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}

#[tokio::test]
async fn a_real_database_resolves_country_and_asn() {
    let Some(city) = from_env("SENTINEL_GEOIP_TEST_CITY_MMDB") else {
        eprintln!("SENTINEL_GEOIP_TEST_CITY_MMDB is unset; skipping the GeoIP integration test");
        return;
    };
    let asn = from_env("SENTINEL_GEOIP_TEST_ASN_MMDB");
    let address: std::net::IpAddr = std::env::var("SENTINEL_GEOIP_TEST_IP")
        .unwrap_or_else(|_| "8.8.8.8".to_owned())
        .parse()
        .expect("SENTINEL_GEOIP_TEST_IP is an IP address");

    // Copy the databases into a private directory: the store scans a whole
    // directory, and this keeps the test independent of what else is in it.
    let dir = std::env::temp_dir().join(format!("sentinel-geoip-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let copy = |source: &PathBuf| {
        let target = dir.join(source.file_name().expect("database has a file name"));
        std::fs::copy(source, &target).expect("database is readable");
        target
    };
    copy(&city);
    if let Some(asn) = &asn {
        copy(asn);
    }

    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    let geoip = GeoIpStore::load(
        Some(store.pool().clone()),
        &GeoIpConfig {
            dir: dir.clone(),
            enabled: true,
            warning_days: 45,
        },
    )
    .await;

    let loaded = geoip.current();
    assert!(!loaded.is_empty(), "a database must be loaded from {dir:?}");
    assert!(loaded.has_city(), "the city database must be loaded");
    eprintln!(
        "loaded {:?}",
        loaded
            .files()
            .iter()
            .map(|file| &file.version)
            .collect::<Vec<_>>()
    );

    let info = geoip.lookup(address);
    eprintln!("{address} -> {info:?}");
    assert!(
        !info.country.is_empty(),
        "the city database must resolve a country for {address}"
    );
    assert!(
        !info.org.is_empty(),
        "the city or ASN database must resolve an organisation for {address}"
    );
    if asn.is_some() {
        assert_ne!(info.asn, 0, "the ASN database must resolve {address}");
        assert!(loaded.has_asn(), "the ASN database must be loaded");
    }

    // The files are recorded for `sentinel geoip show`. The build date of the
    // file is external input, so this test deliberately does not assert how old
    // it is; expiry is covered by the unit tests.
    let status = geoip.status(chrono::Utc::now()).await.unwrap();
    assert!(!status.files.is_empty());
    assert!(status.files.iter().all(|file| !file.sha256.is_empty()));
    assert_eq!(status.city.files, 1);

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn an_empty_directory_degrades_instead_of_failing() {
    let dir = std::env::temp_dir().join(format!("sentinel-geoip-empty-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let store = SqliteStore::connect_in_memory().await.unwrap();
    store.migrate().await.unwrap();
    let geoip = GeoIpStore::load(
        Some(store.pool().clone()),
        &GeoIpConfig {
            dir: dir.clone(),
            enabled: true,
            warning_days: 45,
        },
    )
    .await;

    assert!(geoip.current().is_empty());
    assert_eq!(
        geoip.lookup("192.0.2.1".parse().unwrap()),
        sentinel::enrich::GeoInfo::default()
    );
    assert_eq!(geoip.counters().degraded, 1);

    let status = geoip.status(chrono::Utc::now()).await.unwrap();
    assert!(status.files.is_empty());
    assert!(
        !status.expired,
        "no database is not the same as an expired one"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}
