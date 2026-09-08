//! The SSO web console (`detonate.w33d.xyz/`): the analyst's command center.
//!
//! Mounted behind the gateway `auth=sso` route — the identity is taken from the injected
//! `X-Auth-Subject` / `X-Auth-Email` (Crucible trusts these; it is internal-only). The console shows
//! recent samples (type / size / entropy / verdict pills), submission stats, a paste-hex/text box
//! that runs the SAME static engine as the API, and the IOC list + add-IOC form. Every POST is
//! double-submit CSRF protected, and all sample-supplied text is HTML-escaped on render.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Form;
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use crate::auth;
use crate::engine::{self, Finding};
use crate::error::AppError;
use crate::handlers::api::{run_scan, ScanOutcome};
use crate::handlers::console_view;
use crate::handlers::{html_with_csrf, page, redirect, theme_of};
use crate::model::Ioc;
use crate::{now_secs, AppState};

/// Max bytes accepted from the paste-to-scan box (the console is for quick triage, not big files).
const PASTE_MAX: usize = 1024 * 1024;

// ===========================================================================
// GET / — console dashboard
// ===========================================================================

pub async fn index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let who = auth::identity(&headers);
    let csrf = auth::new_csrf_token();
    let body = build_dashboard(&state, &csrf, None, None).await;
    html_with_csrf(
        StatusCode::OK,
        page("Console", "/", theme_of(&headers), Some(&who.email), &body),
        &csrf,
    )
}

// ===========================================================================
// POST /scan — paste hex/text, reuse the engine
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct PasteForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub filename: String,
}

pub async fn paste_scan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<PasteForm>,
) -> Response {
    let who = auth::identity(&headers);
    let csrf = auth::new_csrf_token();

    if !auth::verify_csrf(&headers, &form.csrf_token) {
        let body = build_dashboard(
            &state,
            &csrf,
            None,
            Some("Your session token expired. Reload the page and submit again."),
        )
        .await;
        return html_with_csrf(
            StatusCode::BAD_REQUEST,
            page("Console", "/", theme_of(&headers), Some(&who.email), &body),
            &csrf,
        );
    }

    let bytes = match decode_paste(&form.mode, &form.content) {
        Ok(b) => b,
        Err(msg) => {
            let body = build_dashboard(&state, &csrf, None, Some(&msg)).await;
            return html_with_csrf(
                StatusCode::BAD_REQUEST,
                page("Console", "/", theme_of(&headers), Some(&who.email), &body),
                &csrf,
            );
        }
    };

    let filename = form.filename.trim();
    let filename = if filename.is_empty() {
        "pasted-sample"
    } else {
        filename
    };
    let outcome = run_scan(&state, &bytes, filename, &who.email).await;
    let body = build_dashboard(&state, &csrf, Some(&outcome), None).await;
    html_with_csrf(
        StatusCode::OK,
        page("Console", "/", theme_of(&headers), Some(&who.email), &body),
        &csrf,
    )
}

// ===========================================================================
// POST /iocs — add a known-bad hash
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct IocForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub label: String,
}

pub async fn add_ioc(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<IocForm>,
) -> Result<Response, AppError> {
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and submit again.".to_string(),
        ));
    }
    let hash = normalize_hash(&form.hash);
    if hash.len() < 8 {
        return Err(AppError::BadRequest(
            "Enter a valid file hash (hex, e.g. a sha256).".to_string(),
        ));
    }
    let label = form.label.trim();
    let label = if label.is_empty() {
        "known-bad".to_string()
    } else {
        label.chars().take(120).collect()
    };
    state
        .store
        .add_ioc(&Ioc {
            hash,
            label,
            created_at: now_secs(),
        })
        .await?;
    Ok(redirect("/"))
}

/// `POST /iocs/remove` — take one hash off the known-bad list.
///
/// CSRF-guarded exactly like the add path. Removal only changes FUTURE scans: verdicts already
/// recorded against that hash stay as they were, because they are facts about a past submission.
pub async fn remove_ioc(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<IocRemoveForm>,
) -> Result<Response, AppError> {
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and submit again.".to_string(),
        ));
    }
    let hash = normalize_hash(&form.hash);
    if hash.is_empty() {
        return Err(AppError::BadRequest("Enter a valid file hash.".to_string()));
    }
    state.store.remove_ioc(&hash).await?;
    Ok(redirect("/iocs"))
}

#[derive(Debug, Deserialize)]
pub struct IocRemoveForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub hash: String,
}

// ===========================================================================
// GET /api/sample/{sha256} — sample detail (JSON)
// ===========================================================================

/// SSO-gated JSON detail. Returns the stored row plus the full finding list, re-derived
/// deterministically from the quarantined bytes (the bytes are inert input to the analyzer — never
/// executed). If the bytes are no longer in quarantine, only the stored metadata is returned.
pub async fn sample_detail(State(state): State<AppState>, Path(sha256): Path<String>) -> Response {
    let sha = normalize_hash(&sha256);
    let Some(sample) = state.store.get_sample(&sha).await else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "message": "no such sample", "type": "not_found" } })),
        )
            .into_response();
    };

    // Re-derive the full findings from the quarantined bytes when available.
    let findings: Vec<Finding> = match state.quarantine.load(&sample.sha256).await {
        Some(bytes) => {
            let mut f = engine::analyze(&bytes, &sample.filename);
            if let Some(ioc) = state.store.get_ioc(&sample.sha256).await {
                engine::apply_ioc(&mut f.findings, &ioc.label);
            }
            f.findings
        }
        None => Vec::new(),
    };

    Json(json!({
        "sha256": sample.sha256,
        "type": sample.file_type,
        "filename": sample.filename,
        "size": sample.size,
        "entropy": (sample.entropy * 1000.0).round() / 1000.0,
        "verdict": sample.verdict,
        "score": sample.score,
        "findings_count": sample.findings,
        "submitted_by": sample.submitted_by,
        "created_at": sample.created_at,
        "findings": findings,
        "quarantined": !findings.is_empty(),
    }))
    .into_response()
}

// ===========================================================================
// Rendering
// ===========================================================================

async fn build_dashboard(
    state: &AppState,
    csrf: &str,
    result: Option<&ScanOutcome>,
    error: Option<&str>,
) -> String {
    let samples = state.store.list_samples().await;
    let iocs = state.store.list_iocs().await;
    let stats = state.store.stats().await;

    let result = result.map(|outcome| console_view::ResultView {
        verdict: &outcome.sample.verdict,
        cached: outcome.cached,
        sha256: &outcome.sample.sha256,
        file_type: &outcome.sample.file_type,
        size: outcome.sample.size,
        entropy: outcome.sample.entropy,
        score: outcome.sample.score,
        findings: &outcome.findings,
    });

    console_view::render_dashboard(csrf, &samples, &iocs, stats, result.as_ref(), error)
}

/// Decode the paste box into bytes. `hex` parses whitespace-tolerant hex; anything else is UTF-8.
fn decode_paste(mode: &str, content: &str) -> Result<Vec<u8>, String> {
    if content.trim().is_empty() {
        return Err("Nothing to analyze — paste some content first.".to_string());
    }
    if mode == "hex" {
        let compact: String = content.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() % 2 != 0 {
            return Err("Hex input has an odd number of digits.".to_string());
        }
        hex::decode(&compact)
            .map_err(|_| "Hex input contains non-hex characters (use 0-9 a-f).".to_string())
    } else {
        Ok(content.as_bytes().to_vec())
    }
    .and_then(|b| {
        if b.len() > PASTE_MAX {
            Err("Pasted sample is too large for the console (use POST /api/scan).".to_string())
        } else {
            Ok(b)
        }
    })
}

/// Normalize a user-supplied hash to lowercase hex (strip whitespace, drop non-hex).
fn normalize_hash(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Severity;
    use crate::model::{Ioc, Sample};

    fn sample(verdict: &str) -> Sample {
        Sample {
            id: "smp_test".to_string(),
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            filename: "probe<\"&'>.bin".to_string(),
            size: 2048,
            file_type: "binary<&>".to_string(),
            entropy: 7.125,
            verdict: verdict.to_string(),
            score: 45.0,
            findings: 1,
            submitted_by: "analyst@example.test".to_string(),
            created_at: 0,
        }
    }

    fn finding(severity: Severity) -> Finding {
        Finding {
            type_: "macro<script>".to_string(),
            severity,
            detail: "detail & evidence".to_string(),
        }
    }

    fn outcome(cached: bool, findings: Vec<Finding>) -> ScanOutcome {
        ScanOutcome {
            sample: sample("malicious"),
            findings,
            cached,
        }
    }

    fn byte_fingerprint(value: &str) -> u64 {
        value
            .as_bytes()
            .iter()
            .fold(0xcbf29ce484222325, |hash, byte| {
                (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
            })
    }

    #[tokio::test]
    async fn render_dashboard_empty() {
        let state = crate::build_dev_state();
        let html = build_dashboard(&state, "csrf<&", None, None).await;

        assert!(html.contains("<div class=\"stat__num\">0</div>"));
        assert!(html.contains("No samples yet."));
        assert!(html.contains("No IOC hashes yet."));
        assert!(!html.contains("role=\"alert\""));
        assert_eq!(byte_fingerprint(&html), 5_918_043_190_623_345_795);
    }

    #[tokio::test]
    async fn render_dashboard_populated() {
        let state = crate::build_dev_state();
        state
            .store
            .create_sample(&sample("malicious"))
            .await
            .unwrap();
        state
            .store
            .add_ioc(&Ioc {
                hash: "fedcba9876543210fedcba9876543210".to_string(),
                label: "known<&>".to_string(),
                created_at: 1,
            })
            .await
            .unwrap();

        let html = build_dashboard(&state, "csrf<&", None, None).await;

        assert!(html.contains("<div class=\"stat__num\">1</div>"));
        assert!(html.contains("sample-table"));
        assert!(html.contains("ioc-item"));
        assert_eq!(byte_fingerprint(&html), 16_139_165_796_161_518_432);
    }

    #[tokio::test]
    async fn render_dashboard_error_precedence() {
        let state = crate::build_dev_state();
        let outcome = outcome(true, vec![finding(Severity::Critical)]);
        let html = build_dashboard(&state, "csrf", Some(&outcome), Some("x<y")).await;

        assert!(html.contains(
            "<div class=\"banner banner--down\" role=\"alert\"><span class=\"banner__msg\">x&lt;y</span></div>"
        ));
        assert!(!html.contains("verdict-tile__word"));
        assert_eq!(byte_fingerprint(&html), 11_514_236_896_659_455_511);
    }

    #[test]
    fn decode_hex_and_text() {
        assert_eq!(
            decode_paste("hex", "4d 5a 90 00").unwrap(),
            vec![0x4D, 0x5A, 0x90, 0x00]
        );
        assert_eq!(decode_paste("text", "hi").unwrap(), b"hi".to_vec());
        assert!(decode_paste("hex", "zzz").is_err());
        assert!(decode_paste("hex", "abc").is_err()); // odd length
        assert!(decode_paste("text", "   ").is_err());
    }

    #[test]
    fn normalize_hash_strips_noise() {
        assert_eq!(normalize_hash("DEAD beef!!"), "deadbeef");
    }
}
