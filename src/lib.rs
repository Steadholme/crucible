//! Crucible — file detonation / upload threat analysis for the Steadholme stack.
//!
//! Library root: defines [`AppState`], wires the routes via [`app`], and provides
//! [`build_dev_state`] (in-memory store, audit off, temp quarantine) and [`build_state_from_env`]
//! (env-selected store + Watchtower audit + the `/data` quarantine). Integration tests consume
//! [`app`] directly via `tower::oneshot`, exactly like the rest of the estate.
//!
//! Crucible serves TWO surfaces on one subdomain (`detonate.w33d.xyz`), split at the Sluice gateway:
//!
//! - The WEB console at `/` is `auth=sso` (gateway-injected `X-Auth-*`): recent samples, submission
//!   stats, a paste-to-scan box that reuses the engine, and the IOC list + add form. Crucible is
//!   internal-only and trusts the injected identity headers.
//! - The scan API at `/api/scan` is `auth=public` at the gateway — a service client
//!   (Corvid/Aperture/Eddy) cannot speak the browser OIDC/cookie SSO — so Crucible does its OWN
//!   bearer auth there against the shared `CRUCIBLE_SERVICE_TOKEN`.
//!
//! HONEST v1 scope: the verdict is computed from STATIC heuristics only (see [`engine`]). Crucible
//! NEVER executes, detonates, or decompresses a sample. The real isolated detonation layer
//! (sandbox / microVM) is a separate, future build — see the README `deferred` section.
//!
//! Endpoints:
//! - `GET  /healthz`              liveness (container HEALTHCHECK)
//! - `GET  /`                     SSO console (samples, stats, paste-scan, IOC management)
//! - `POST /scan`                 SSO paste-to-scan (CSRF-checked)
//! - `POST /iocs`                 SSO add-IOC (CSRF-checked)
//! - `POST /api/scan`             public service-token API: analyze an upload, return the verdict
//! - `GET  /api/sample/{sha256}`  SSO sample detail (JSON)

pub mod audit;
pub mod auth;
pub mod config;
pub mod engine;
pub mod error;
pub mod gateway_observe;
pub mod handlers;
pub mod model;
pub mod quarantine;
pub mod store;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::routing::{get, post};
use axum::Router;
use rand::rngs::OsRng;
use rand::RngCore;

use crate::audit::AuditSink;
use crate::config::{env_nonempty, Config};
use crate::quarantine::Quarantine;
use crate::store::{InMemoryStore, PgStore, Store};

/// Shared application state. Cheap to clone (everything behind `Arc` / cloneable handles).
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Arc<dyn Store>,
    pub quarantine: Arc<Quarantine>,
    pub audit: AuditSink,
}

/// Build the router wiring all endpoints onto `state`.
///
/// The console routes sit at the service root (Sluice forwards them unmodified); `/api/scan` is the
/// public service-token surface (Crucible enforces its own bearer auth there). `/api/sample/{sha}`
/// stays behind the SSO console route at the gateway.
pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(handlers::health::healthz))
        .route(handlers::APP_CSS_PATH, get(handlers::app_css_asset))
        // --- SSO web console ---
        .route("/", get(handlers::console::index))
        .route("/scan", post(handlers::console::paste_scan))
        .route("/samples", get(handlers::pages::samples_page))
        .route("/sample/{sha256}", get(handlers::pages::sample_page))
        .route(
            "/iocs",
            get(handlers::pages::iocs_page).post(handlers::console::add_ioc),
        )
        .route("/iocs/remove", post(handlers::console::remove_ioc))
        .route("/api", get(handlers::pages::api_page))
        .route(
            "/api/sample/{sha256}",
            get(handlers::console::sample_detail),
        )
        // --- public service-token scan API ---
        .route("/api/scan", post(handlers::api::scan))
        // OBSERVATION ONLY — rejects nothing. Records which callers arrive without a gateway
        // signature so the exempt list is derived from production traffic rather than guessed,
        // before identity verification is switched on (2026-09-14 audit, finding A).
        .layer(axum::middleware::from_fn(
            gateway_observe::observe_gateway_identity,
        ))
        .with_state(state)
}

/// Construct dev state: dev [`Config`] (temp quarantine), an empty [`InMemoryStore`], and a disabled
/// audit sink. Tests reuse this shape (no database, no `/data`, no Watchtower).
pub fn build_dev_state() -> AppState {
    let config = Config::dev();
    let quarantine = Arc::new(Quarantine::new(config.data_dir.clone()));
    AppState {
        config: Arc::new(config),
        store: Arc::new(InMemoryStore::new()),
        quarantine,
        audit: AuditSink::disabled(),
    }
}

/// Build runtime state from the environment.
///
/// [`Config`] comes from [`Config::from_env`]. The store is selected by `CRUCIBLE_STORE`:
/// - `memory` (default): empty [`InMemoryStore`] — no database required.
/// - `postgres`: connect `CRUCIBLE_DATABASE_URL` (or `DATABASE_URL`), run the idempotent migration,
///   wire [`PgStore`].
///
/// The audit sink is enabled by `AUDIT_ENABLED` + `WATCHTOWER_URL` + `AUDIT_INGEST_TOKEN`. Returns
/// an error string on misconfiguration so `main` can fail loudly.
pub async fn build_state_from_env() -> Result<AppState, String> {
    let config = Config::from_env();

    let store_kind = env_nonempty("CRUCIBLE_STORE").unwrap_or_else(|| "memory".to_string());
    let store: Arc<dyn Store> = match store_kind.as_str() {
        "postgres" => {
            let database_url = env_nonempty("CRUCIBLE_DATABASE_URL")
                .or_else(|| env_nonempty("DATABASE_URL"))
                .ok_or_else(|| {
                    "CRUCIBLE_STORE=postgres requires CRUCIBLE_DATABASE_URL".to_string()
                })?;
            tracing::info!("CRUCIBLE_STORE=postgres — connecting to database");
            let pg = PgStore::connect(&database_url)
                .await
                .map_err(|e| format!("connect postgres: {e}"))?;
            pg.migrate()
                .await
                .map_err(|e| format!("run migration: {e}"))?;
            tracing::info!("postgres store ready (migrated)");
            Arc::new(pg)
        }
        "memory" => Arc::new(InMemoryStore::new()),
        other => {
            return Err(format!(
                "unknown CRUCIBLE_STORE={other} (use memory|postgres)"
            ))
        }
    };

    let quarantine = Arc::new(Quarantine::new(config.data_dir.clone()));
    tracing::info!(root = %config.data_dir.display(), "quarantine ready (content-addressed)");

    let audit = AuditSink::start(
        env_truthy("AUDIT_ENABLED"),
        &env_nonempty("WATCHTOWER_URL").unwrap_or_default(),
        env_nonempty("AUDIT_INGEST_TOKEN").as_deref(),
    );

    Ok(AppState {
        config: Arc::new(config),
        store,
        quarantine,
        audit,
    })
}

/// Interpret a boolean-ish env var (`on` / `true` / `1` / `yes`, case-insensitive).
fn env_truthy(key: &str) -> bool {
    matches!(
        std::env::var(key)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "on" | "true" | "1" | "yes"
    )
}

/// Current wall-clock time in epoch seconds (`created_at` granularity).
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_secs() as i64
}

/// Generate a random URL-safe alphanumeric string of `len` characters from a 62-symbol alphabet,
/// via the OS CSPRNG. Used for sample ids and the CSRF token. The modulo over 62 introduces a
/// negligible bias that is irrelevant for tokens of this size.
pub fn random_alnum(len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char)
        .collect()
}
