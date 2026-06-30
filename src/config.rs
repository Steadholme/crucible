//! Server configuration, env-driven with working dev defaults.
//!
//! Every value keeps its dev default when the corresponding env var is unset/empty, so the
//! in-memory dev path boots with NO configuration and NO database — exactly like the rest of the
//! estate. Production overrides each via the environment.

use std::path::PathBuf;

/// Default listen address (all interfaces, internal-only port 9320).
pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:9320";

/// Public base URL of this service (used only for absolute links / the README).
pub const DEFAULT_PUBLIC_BASE_URL: &str = "https://detonate.w33d.xyz";

/// Hard cap on an analyzed sample, bytes. Larger uploads are rejected (`413`) before analysis.
pub const DEFAULT_MAX_UPLOAD: usize = 64 * 1024 * 1024;

/// Hard cap on how many sample / IOC rows the console renders.
pub const LIST_LIMIT: usize = 100;

/// The default shared service token for `POST /api/scan`. Internal estate callers
/// (Corvid/Aperture/Eddy) present it as `Authorization: Bearer <token>`. Production MUST override
/// it via `CRUCIBLE_SERVICE_TOKEN`; the default only keeps the DB-free dev/test path working.
pub const DEFAULT_SERVICE_TOKEN: &str = "crucible_dev_token";

/// Runtime configuration. Cheap to clone; shared read-only behind `Arc`.
#[derive(Clone, Debug)]
pub struct Config {
    /// Listen address (`BIND_ADDR`).
    pub bind_addr: String,
    /// Public base URL (`PUBLIC_BASE_URL`).
    pub public_base_url: String,
    /// Content-addressed quarantine root on disk (`CRUCIBLE_DATA_DIR`, default `/data`).
    pub data_dir: PathBuf,
    /// Hard cap on an analyzed sample, bytes (`MAX_UPLOAD`).
    pub max_upload: usize,
    /// Shared bearer token guarding `POST /api/scan` (`CRUCIBLE_SERVICE_TOKEN`).
    pub service_token: String,
}

impl Config {
    /// Default development configuration (in-memory friendly, no database, quarantine under the
    /// OS temp dir so a local `cargo run` / the test suite never needs `/data`).
    pub fn dev() -> Self {
        Config {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            public_base_url: DEFAULT_PUBLIC_BASE_URL.to_string(),
            data_dir: std::env::temp_dir().join("crucible-data"),
            max_upload: DEFAULT_MAX_UPLOAD,
            service_token: DEFAULT_SERVICE_TOKEN.to_string(),
        }
    }

    /// Configuration with the dev defaults overridden by environment variables. In production the
    /// quarantine lives at `/data` (the mounted `crucible_data` volume).
    pub fn from_env() -> Self {
        let mut config = Config::dev();
        // In a real deployment the quarantine is the mounted volume, not a temp dir.
        config.data_dir = PathBuf::from("/data");
        if let Some(v) = env_nonempty("BIND_ADDR") {
            config.bind_addr = v;
        }
        if let Some(v) = env_nonempty("PUBLIC_BASE_URL") {
            config.public_base_url = v.trim_end_matches('/').to_string();
        }
        if let Some(v) = env_nonempty("CRUCIBLE_DATA_DIR") {
            config.data_dir = PathBuf::from(v);
        }
        if let Some(n) = env_nonempty("MAX_UPLOAD").and_then(|v| v.parse::<usize>().ok()) {
            if n > 0 {
                config.max_upload = n;
            }
        }
        if let Some(v) = env_nonempty("CRUCIBLE_SERVICE_TOKEN") {
            config.service_token = v;
        } else {
            tracing::warn!(
                "CRUCIBLE_SERVICE_TOKEN unset — /api/scan is guarded by the built-in dev token"
            );
        }
        config
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::dev()
    }
}

/// Read an env var, returning `None` when unset OR empty (empty never clobbers a default).
pub fn env_nonempty(key: &str) -> Option<String> {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => Some(v),
        _ => None,
    }
}
