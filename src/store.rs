//! Sample + IOC storage.
//!
//! `Store` is a small async trait with an in-memory and a PostgreSQL implementation, mirroring the
//! estate seam: handlers depend only on the trait, so a FusionDB-backed store can drop in later.
//! The PostgreSQL layer uses ONLY portable standard SQL (TEXT / BIGINT / DOUBLE PRECISION, PK /
//! UNIQUE / NOT NULL / DEFAULT, `INSERT .. ON CONFLICT`, `CREATE INDEX`) and runtime queries (no
//! compile-time macros), so the build needs NO database and the same statements later run unchanged
//! on FusionDB over pgwire.
//!
//! The methods are `async`: the axum handlers `.await` them directly on the serving runtime, and
//! `PgStore` drives sqlx natively — there is NO `block_in_place` and NO sync-over-async bridge, so a
//! DB round-trip never blocks a worker thread. Dedup + IOC idempotency are enforced by the DB
//! UNIQUE / PRIMARY KEY constraints (`ON CONFLICT DO NOTHING`), so no in-process write serializer is
//! needed.

use std::sync::Mutex;

use async_trait::async_trait;
use thiserror::Error;

use crate::config::LIST_LIMIT;
use crate::model::{Ioc, Sample, SampleStats};

/// Storage failure surfaced to the handler layer.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("store error: {0}")]
    Backend(String),
}

/// Pluggable sample + IOC store.
#[async_trait]
pub trait Store: Send + Sync {
    /// Recent samples, newest-first (`created_at` DESC), capped at [`LIST_LIMIT`].
    async fn list_samples(&self) -> Vec<Sample>;
    /// One sample by its content hash.
    async fn get_sample(&self, sha256: &str) -> Option<Sample>;
    /// Insert a sample. Returns `Ok(true)` when newly inserted, `Ok(false)` when the `sha256`
    /// already existed (dedup — the caller serves the cached verdict).
    async fn create_sample(&self, sample: &Sample) -> Result<bool, StoreError>;
    /// Aggregate verdict counters for the console.
    async fn stats(&self) -> SampleStats;

    /// Known-bad IOC hashes, newest-first, capped at [`LIST_LIMIT`].
    async fn list_iocs(&self) -> Vec<Ioc>;
    /// Look up an IOC by hash.
    async fn get_ioc(&self, hash: &str) -> Option<Ioc>;
    /// Insert an IOC. Returns `Ok(true)` when newly inserted, `Ok(false)` on an existing hash.
    async fn add_ioc(&self, ioc: &Ioc) -> Result<bool, StoreError>;
    /// Remove an IOC by hash. Returns `Ok(true)` when a row was removed, `Ok(false)` when the hash
    /// was not on the list. Removing an IOC only stops FUTURE scans matching it — verdicts already
    /// recorded against that hash are historical facts and are never rewritten.
    async fn remove_ioc(&self, hash: &str) -> Result<bool, StoreError>;
}

// --------------------------------------------------------------------------------------
// In-memory store (the default; keeps the whole service database-free for dev + tests).
// --------------------------------------------------------------------------------------

#[derive(Default)]
pub struct InMemoryStore {
    samples: Mutex<Vec<Sample>>,
    iocs: Mutex<Vec<Ioc>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Store for InMemoryStore {
    // The std `Mutex` is fine throughout: each critical section is fully synchronous (no `.await`
    // inside), so a guard is never held across a yield point.
    async fn list_samples(&self) -> Vec<Sample> {
        let s = self.samples.lock().expect("samples lock poisoned");
        let mut v: Vec<Sample> = s.clone();
        v.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        v.truncate(LIST_LIMIT);
        v
    }

    async fn get_sample(&self, sha256: &str) -> Option<Sample> {
        self.samples
            .lock()
            .expect("samples lock poisoned")
            .iter()
            .find(|s| s.sha256 == sha256)
            .cloned()
    }

    async fn create_sample(&self, sample: &Sample) -> Result<bool, StoreError> {
        let mut s = self.samples.lock().expect("samples lock poisoned");
        if s.iter().any(|x| x.sha256 == sample.sha256) {
            return Ok(false);
        }
        s.push(sample.clone());
        Ok(true)
    }

    async fn stats(&self) -> SampleStats {
        let s = self.samples.lock().expect("samples lock poisoned");
        let mut stats = SampleStats {
            total: s.len() as i64,
            ..Default::default()
        };
        for x in s.iter() {
            match x.verdict.as_str() {
                "malicious" => stats.malicious += 1,
                "suspicious" => stats.suspicious += 1,
                _ => stats.clean += 1,
            }
        }
        stats
    }

    async fn list_iocs(&self) -> Vec<Ioc> {
        let i = self.iocs.lock().expect("iocs lock poisoned");
        let mut v: Vec<Ioc> = i.clone();
        v.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.hash.cmp(&b.hash))
        });
        v.truncate(LIST_LIMIT);
        v
    }

    async fn get_ioc(&self, hash: &str) -> Option<Ioc> {
        self.iocs
            .lock()
            .expect("iocs lock poisoned")
            .iter()
            .find(|i| i.hash == hash)
            .cloned()
    }

    async fn add_ioc(&self, ioc: &Ioc) -> Result<bool, StoreError> {
        let mut i = self.iocs.lock().expect("iocs lock poisoned");
        if i.iter().any(|x| x.hash == ioc.hash) {
            return Ok(false);
        }
        i.push(ioc.clone());
        Ok(true)
    }

    async fn remove_ioc(&self, hash: &str) -> Result<bool, StoreError> {
        let mut i = self.iocs.lock().expect("iocs lock poisoned");
        let before = i.len();
        i.retain(|x| x.hash != hash);
        Ok(i.len() != before)
    }
}

// --------------------------------------------------------------------------------------
// PostgreSQL-backed store (portable: standard SQL, runtime queries, no macros).
// --------------------------------------------------------------------------------------

use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::Row;

/// PostgreSQL-backed [`Store`]. Holds just a `PgPool`.
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    /// Open a pooled connection. Async; call from within a Tokio runtime.
    pub async fn connect(database_url: &str) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(database_url)
            .await?;
        Ok(Self::from_pool(pool))
    }

    /// Construct from an existing pool (used by tests that share a pool).
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Idempotent, portable migration. Standard SQL only — safe to run on every startup.
    pub async fn migrate(&self) -> Result<(), sqlx::Error> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS samples (\
                 id TEXT PRIMARY KEY, \
                 sha256 TEXT NOT NULL UNIQUE, \
                 filename TEXT NOT NULL DEFAULT '', \
                 size BIGINT NOT NULL, \
                 \"type\" TEXT NOT NULL DEFAULT '', \
                 entropy DOUBLE PRECISION NOT NULL DEFAULT 0, \
                 verdict TEXT NOT NULL, \
                 score DOUBLE PRECISION NOT NULL DEFAULT 0, \
                 findings BIGINT NOT NULL DEFAULT 0, \
                 submitted_by TEXT NOT NULL DEFAULT '', \
                 created_at BIGINT\
             )",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS idx_samples_sha256 ON samples (sha256)")
            .execute(&self.pool)
            .await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS idx_samples_created_at ON samples (created_at)")
            .execute(&self.pool)
            .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS iocs (\
                 hash TEXT PRIMARY KEY, \
                 label TEXT NOT NULL, \
                 created_at BIGINT\
             )",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    fn sample_from_row(row: &sqlx::postgres::PgRow) -> Result<Sample, sqlx::Error> {
        Ok(Sample {
            id: row.try_get("id")?,
            sha256: row.try_get("sha256")?,
            filename: row.try_get("filename")?,
            size: row.try_get("size")?,
            file_type: row.try_get("type")?,
            entropy: row.try_get("entropy")?,
            verdict: row.try_get("verdict")?,
            score: row.try_get("score")?,
            findings: row.try_get("findings")?,
            submitted_by: row.try_get("submitted_by")?,
            created_at: row.try_get("created_at")?,
        })
    }

    const SAMPLE_COLS: &'static str = "id, sha256, filename, size, \"type\", entropy, verdict, \
         score, findings, submitted_by, created_at";

    async fn list_samples_async(&self) -> Result<Vec<Sample>, sqlx::Error> {
        let sql = format!(
            "SELECT {} FROM samples ORDER BY created_at DESC, id DESC LIMIT $1",
            Self::SAMPLE_COLS
        );
        let rows = sqlx::query(&sql)
            .bind(LIST_LIMIT as i64)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(Self::sample_from_row).collect()
    }

    async fn get_sample_async(&self, sha256: &str) -> Result<Option<Sample>, sqlx::Error> {
        let sql = format!(
            "SELECT {} FROM samples WHERE sha256 = $1",
            Self::SAMPLE_COLS
        );
        let row = sqlx::query(&sql)
            .bind(sha256)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(Self::sample_from_row(&r)?)),
            None => Ok(None),
        }
    }

    async fn create_sample_async(&self, s: &Sample) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            "INSERT INTO samples \
                 (id, sha256, filename, size, \"type\", entropy, verdict, score, findings, \
                  submitted_by, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (sha256) DO NOTHING",
        )
        .bind(&s.id)
        .bind(&s.sha256)
        .bind(&s.filename)
        .bind(s.size)
        .bind(&s.file_type)
        .bind(s.entropy)
        .bind(&s.verdict)
        .bind(s.score)
        .bind(s.findings)
        .bind(&s.submitted_by)
        .bind(s.created_at)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn stats_async(&self) -> Result<SampleStats, sqlx::Error> {
        let rows = sqlx::query("SELECT verdict, COUNT(*) AS n FROM samples GROUP BY verdict")
            .fetch_all(&self.pool)
            .await?;
        let mut stats = SampleStats::default();
        for r in rows.iter() {
            let verdict: String = r.try_get("verdict")?;
            let n: i64 = r.try_get("n")?;
            stats.total += n;
            match verdict.as_str() {
                "malicious" => stats.malicious += n,
                "suspicious" => stats.suspicious += n,
                _ => stats.clean += n,
            }
        }
        Ok(stats)
    }

    async fn list_iocs_async(&self) -> Result<Vec<Ioc>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT hash, label, created_at FROM iocs ORDER BY created_at DESC, hash ASC LIMIT $1",
        )
        .bind(LIST_LIMIT as i64)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(Ioc {
                    hash: r.try_get("hash")?,
                    label: r.try_get("label")?,
                    created_at: r.try_get("created_at")?,
                })
            })
            .collect()
    }

    async fn get_ioc_async(&self, hash: &str) -> Result<Option<Ioc>, sqlx::Error> {
        let row = sqlx::query("SELECT hash, label, created_at FROM iocs WHERE hash = $1")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(Ioc {
                hash: r.try_get("hash")?,
                label: r.try_get("label")?,
                created_at: r.try_get("created_at")?,
            })),
            None => Ok(None),
        }
    }

    async fn add_ioc_async(&self, ioc: &Ioc) -> Result<bool, sqlx::Error> {
        let res = sqlx::query(
            "INSERT INTO iocs (hash, label, created_at) VALUES ($1, $2, $3) \
             ON CONFLICT (hash) DO NOTHING",
        )
        .bind(&ioc.hash)
        .bind(&ioc.label)
        .bind(ioc.created_at)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn remove_ioc_async(&self, hash: &str) -> Result<bool, sqlx::Error> {
        let res = sqlx::query("DELETE FROM iocs WHERE hash = $1")
            .bind(hash)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() == 1)
    }
}

#[async_trait]
impl Store for PgStore {
    async fn list_samples(&self) -> Vec<Sample> {
        self.list_samples_async().await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "pg list_samples failed");
            Vec::new()
        })
    }

    async fn get_sample(&self, sha256: &str) -> Option<Sample> {
        self.get_sample_async(sha256).await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "pg get_sample failed");
            None
        })
    }

    async fn create_sample(&self, sample: &Sample) -> Result<bool, StoreError> {
        self.create_sample_async(sample)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn stats(&self) -> SampleStats {
        self.stats_async().await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "pg stats failed");
            SampleStats::default()
        })
    }

    async fn list_iocs(&self) -> Vec<Ioc> {
        self.list_iocs_async().await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "pg list_iocs failed");
            Vec::new()
        })
    }

    async fn get_ioc(&self, hash: &str) -> Option<Ioc> {
        self.get_ioc_async(hash).await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "pg get_ioc failed");
            None
        })
    }

    async fn add_ioc(&self, ioc: &Ioc) -> Result<bool, StoreError> {
        self.add_ioc_async(ioc)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn remove_ioc(&self, hash: &str) -> Result<bool, StoreError> {
        self.remove_ioc_async(hash)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))
    }
}
