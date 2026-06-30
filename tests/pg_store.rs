//! PostgreSQL `Store` integration test.
//!
//! Runs ONLY when `TEST_DATABASE_URL` is set (it needs an external Postgres). When unset the test
//! prints a note and returns early — it never fails the default `cargo test` run, which stays
//! database-free. Spin up a throwaway Postgres and run:
//!
//! ```text
//! docker run --rm -d -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=crucible \
//!   -p 127.0.0.1:55470:5432 postgres:18-alpine
//! TEST_DATABASE_URL=postgres://postgres:pw@127.0.0.1:55470/crucible \
//!   cargo test --test pg_store -- --nocapture
//! ```
//!
//! The `Store` trait is async: each method `.await`s sqlx natively (no `block_in_place`), so it runs
//! on any Tokio scheduler — this test stays on `multi_thread` for parallel queries. It exercises the
//! exact portable SQL the migration / queries use (TEXT/BIGINT/DOUBLE PRECISION, the quoted `"type"`
//! column, `INSERT .. ON CONFLICT DO NOTHING`, the GROUP BY stats), so a regression there fails here.

use crucible::engine::content_hash;
use crucible::model::{Ioc, Sample};
use crucible::store::{PgStore, Store};
use crucible::now_secs;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_store_full_integration() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!(
            "NOTE: TEST_DATABASE_URL not set — skipping Postgres integration test \
             (needs external Postgres). This is expected for the default test run."
        );
        return;
    };

    let pg = PgStore::connect(&url).await.expect("connect TEST_DATABASE_URL");
    pg.migrate().await.expect("migrate");
    pg.migrate().await.expect("migrate is idempotent");

    let sha = content_hash(format!("pg-sample-{}", now_secs()).as_bytes());
    let sample = Sample {
        id: format!("smp_{}", now_secs()),
        sha256: sha.clone(),
        filename: "evil.pdf.exe".to_string(),
        size: 4096,
        file_type: "pe-executable".to_string(),
        entropy: 7.55,
        verdict: "malicious".to_string(),
        score: 100.0,
        findings: 3,
        submitted_by: "corvid".to_string(),
        created_at: now_secs(),
    };

    // Insert -> true; identical sha re-insert -> false (dedup via ON CONFLICT).
    assert!(pg.create_sample(&sample).await.expect("insert"));
    assert!(!pg.create_sample(&sample).await.expect("dedup insert"));

    let got = pg.get_sample(&sha).await.expect("get_sample");
    assert_eq!(got.file_type, "pe-executable");
    assert_eq!(got.verdict, "malicious");
    assert!((got.entropy - 7.55).abs() < 1e-9);

    assert!(pg.list_samples().await.iter().any(|s| s.sha256 == sha));

    let stats = pg.stats().await;
    assert!(stats.total >= 1);
    assert!(stats.malicious >= 1);

    // IOC insert is idempotent on the hash PK.
    let ioc = Ioc {
        hash: sha.clone(),
        label: "Test/Emotet".to_string(),
        created_at: now_secs(),
    };
    assert!(pg.add_ioc(&ioc).await.expect("add_ioc"));
    assert!(!pg.add_ioc(&ioc).await.expect("dedup ioc"));
    assert_eq!(pg.get_ioc(&sha).await.expect("get_ioc").label, "Test/Emotet");
}
