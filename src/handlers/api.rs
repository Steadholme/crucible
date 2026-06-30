//! The public scan API (`/api/scan`) — Crucible's OWN bearer-token auth surface, plus the shared
//! analysis pipeline reused by the SSO console.
//!
//! `/api/scan` is `auth=public` at the Sluice gateway (a service client cannot speak the browser
//! OIDC/cookie SSO), so Crucible authenticates every call itself against the shared
//! `CRUCIBLE_SERVICE_TOKEN` (`Authorization: Bearer <token>`, constant-time compared). A missing /
//! wrong token gets a `401` JSON error envelope.
//!
//! The body is either a `multipart/form-data` upload (the `file` field) or a raw request body. The
//! bytes are analyzed STATICALLY (never executed), content-addressed into the quarantine, deduped by
//! sha256, scored, and returned as a JSON verdict. A `malicious` verdict emits a non-blocking
//! `crucible.malicious` audit event.

use axum::extract::{FromRequest, Multipart, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::audit::AuditEvent;
use crate::engine::{self, Finding, Verdict};
use crate::model::Sample;
use crate::{now_secs, random_alnum, AppState};

/// Length of the short random sample row id.
const SAMPLE_ID_LEN: usize = 16;
/// Hard cap on a stored display filename (characters).
const MAX_NAME_CHARS: usize = 255;

/// The result of running the analysis pipeline once: the persisted (or cached) row, the full finding
/// list (re-derived deterministically from the bytes), and whether this was a dedup cache hit.
pub struct ScanOutcome {
    pub sample: Sample,
    pub findings: Vec<Finding>,
    pub cached: bool,
}

/// `POST /api/scan` — authenticate, read the upload (multipart `file` or raw body), analyze, store,
/// and return the JSON verdict.
pub async fn scan(State(state): State<AppState>, request: Request) -> Response {
    let headers = request.headers().clone();

    // --- own bearer-token auth ---------------------------------------------
    if !crate::auth::verify_service_token(&headers, &state.config.service_token) {
        return unauthorized();
    }

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    // Optional submitter label (Corvid/Aperture/Eddy identify themselves here); sanitized.
    let source = sanitize_label(
        &header_str(&headers, "x-crucible-source").unwrap_or_else(|| "api".to_string()),
    );

    let (filename, bytes) = if content_type.starts_with("multipart/form-data") {
        match read_multipart(&state, request).await {
            Ok(v) => v,
            Err(resp) => return resp,
        }
    } else {
        let filename = header_str(&headers, "x-crucible-filename").unwrap_or_default();
        match axum::body::to_bytes(request.into_body(), state.config.max_upload).await {
            Ok(b) => (filename, b.to_vec()),
            Err(_) => {
                return error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "Sample exceeds the maximum size.",
                )
            }
        }
    };

    if bytes.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Empty sample — nothing to analyze.",
        );
    }
    if bytes.len() > state.config.max_upload {
        return error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "Sample exceeds the maximum size.",
        );
    }

    let outcome = run_scan(&state, &bytes, &filename, &source).await;
    scan_json(&outcome)
}

/// The shared analysis pipeline, reused by `/api/scan` and the console paste-to-scan box.
///
/// 1. compute the static features (hash, type, entropy, heuristic findings);
/// 2. layer on a local IOC reputation hit (decisive);
/// 3. score + verdict;
/// 4. dedup by sha256 — a known sample returns its cached row (re-derived findings, no re-store);
/// 5. otherwise quarantine the bytes content-addressed, persist the row, and (if malicious) emit the
///    non-blocking `crucible.malicious` audit event.
///
/// Steps 4 and the quarantine/insert are best-effort against store/disk errors: the verdict is
/// ALWAYS returned even if persistence fails, mirroring the estate's "analysis still served" posture.
pub async fn run_scan(
    state: &AppState,
    bytes: &[u8],
    filename: &str,
    submitted_by: &str,
) -> ScanOutcome {
    let mut features = engine::analyze(bytes, filename);

    if let Some(ioc) = state.store.get_ioc(&features.sha256).await {
        engine::apply_ioc(&mut features.findings, &ioc.label);
    }
    let (score, verdict) = engine::score_and_verdict(&features.findings);

    // Dedup: a previously analyzed sample returns its stored verdict (findings re-derived above).
    if let Some(existing) = state.store.get_sample(&features.sha256).await {
        return ScanOutcome {
            sample: existing,
            findings: features.findings,
            cached: true,
        };
    }

    // Content-address the bytes into the quarantine (best-effort).
    if let Err(e) = state.quarantine.store(&features.sha256, bytes).await {
        tracing::warn!(error = %e, sha = %features.sha256, "quarantine store failed (verdict still returned)");
    }

    let sample = Sample {
        id: format!("smp_{}", random_alnum(SAMPLE_ID_LEN)),
        sha256: features.sha256.clone(),
        filename: filename.chars().take(MAX_NAME_CHARS).collect(),
        size: features.size,
        file_type: features.file_type.clone(),
        entropy: features.entropy,
        verdict: verdict.as_str().to_string(),
        score,
        findings: features.findings.len() as i64,
        submitted_by: submitted_by.to_string(),
        created_at: now_secs(),
    };

    match state.store.create_sample(&sample).await {
        Ok(true) => {
            tracing::info!(sha = %sample.sha256, verdict = %sample.verdict, "sample analyzed");
            if verdict == Verdict::Malicious {
                state.audit.emit(AuditEvent::warning(
                    "crucible.malicious",
                    submitted_by,
                    &sample.sha256,
                    &format!(
                        "verdict=malicious score={score:.0} type={}",
                        sample.file_type
                    ),
                ));
            }
        }
        // Lost a race to a concurrent identical submission — harmless; the row exists either way.
        Ok(false) => tracing::debug!(sha = %sample.sha256, "sample raced an identical insert"),
        Err(e) => tracing::warn!(error = %e, "sample insert failed (verdict still returned)"),
    }

    ScanOutcome {
        sample,
        findings: features.findings,
        cached: false,
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Read the `file` field (bytes + filename) from a multipart body; other fields are drained.
async fn read_multipart(
    state: &AppState,
    request: Request,
) -> Result<(String, Vec<u8>), Response> {
    let mut multipart = Multipart::from_request(request, state).await.map_err(|e| {
        error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            &format!("Malformed multipart body: {e}"),
        )
    })?;

    let mut filename = String::new();
    let mut file: Option<Vec<u8>> = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                return Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!("Upload failed (it may exceed the size limit): {e}"),
                ))
            }
        };
        match field.name().unwrap_or("") {
            "file" => {
                if let Some(fname) = field.file_name() {
                    let t = fname.trim();
                    if !t.is_empty() {
                        filename = t.chars().take(MAX_NAME_CHARS).collect();
                    }
                }
                let data = field.bytes().await.map_err(|e| {
                    error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        &format!("Upload failed (it may exceed the size limit): {e}"),
                    )
                })?;
                file = Some(data.to_vec());
            }
            _ => {
                let _ = field.bytes().await;
            }
        }
    }

    match file {
        Some(b) => Ok((filename, b)),
        None => Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "multipart form is missing the `file` field",
        )),
    }
}

/// Read a trimmed, non-empty header string value.
fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Keep a submitter label to a safe, short, printable set.
fn sanitize_label(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "api".to_string()
    } else {
        cleaned
    }
}

/// Build the JSON verdict response.
fn scan_json(outcome: &ScanOutcome) -> Response {
    let s = &outcome.sample;
    let body = json!({
        "sha256": s.sha256,
        "type": s.file_type,
        "size": s.size,
        // Round entropy to 3 decimals for a stable, compact wire value.
        "entropy": (s.entropy * 1000.0).round() / 1000.0,
        "verdict": s.verdict,
        "score": s.score,
        "cached": outcome.cached,
        "findings": outcome.findings,
    });
    (StatusCode::OK, Json(body)).into_response()
}

/// A `401` with the `WWW-Authenticate: Bearer` challenge + JSON error envelope.
fn unauthorized() -> Response {
    let mut resp = error_response(
        StatusCode::UNAUTHORIZED,
        "invalid_request",
        "Missing or invalid service token. Pass `Authorization: Bearer <CRUCIBLE_SERVICE_TOKEN>`.",
    );
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

/// Build a `{ "error": { message, type } }` JSON response at `status`.
fn error_response(status: StatusCode, type_: &str, message: &str) -> Response {
    (
        status,
        Json(json!({ "error": { "message": message, "type": type_ } })),
    )
        .into_response()
}
