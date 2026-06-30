//! Domain rows: analyzed samples and known-bad IOC hashes.
//!
//! Each struct maps 1:1 to a table row (see [`crate::store`]). Field types are deliberately the
//! portable set the PostgreSQL layer uses (`String` -> TEXT, `i64` -> BIGINT, `f64` -> DOUBLE
//! PRECISION), so the in-memory and Postgres stores share one shape and the SQL stays
//! FusionDB-portable. The detailed per-finding list is NOT persisted (no JSONB in portable SQL);
//! only the finding COUNT is stored, and the full list is re-derived on demand from the quarantined
//! bytes by re-running the deterministic engine.

/// One analyzed sample (maps 1:1 to a `samples` row). The bytes themselves live content-addressed
/// in the quarantine, keyed by `sha256` — never in the database.
#[derive(Clone, Debug)]
pub struct Sample {
    pub id: String,
    pub sha256: String,
    pub filename: String,
    pub size: i64,
    /// Coarse magic-byte type label (the SQL column is `"type"`).
    pub file_type: String,
    pub entropy: f64,
    /// `clean` | `suspicious` | `malicious`.
    pub verdict: String,
    pub score: f64,
    /// Number of heuristic findings recorded for the sample.
    pub findings: i64,
    /// Who submitted it: the SSO analyst email (console) or the API source label.
    pub submitted_by: String,
    pub created_at: i64,
}

/// A known-bad indicator: a file hash with a human label (maps 1:1 to an `iocs` row).
#[derive(Clone, Debug)]
pub struct Ioc {
    pub hash: String,
    pub label: String,
    pub created_at: i64,
}

/// Aggregate verdict counters for the console stat tiles.
#[derive(Clone, Copy, Debug, Default)]
pub struct SampleStats {
    pub total: i64,
    pub malicious: i64,
    pub suspicious: i64,
    pub clean: i64,
}
