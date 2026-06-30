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

use crate::auth::{self, Identity};
use crate::engine::{self, Finding, Severity, Verdict};
use crate::error::AppError;
use crate::handlers::api::{run_scan, ScanOutcome};
use crate::handlers::{esc, fmt_ts, html_with_csrf, human_size, page, redirect, short};
use crate::model::{Ioc, Sample};
use crate::{now_secs, AppState};

/// Max bytes accepted from the paste-to-scan box (the console is for quick triage, not big files).
const PASTE_MAX: usize = 1024 * 1024;

// ===========================================================================
// GET / — console dashboard
// ===========================================================================

pub async fn index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let who = auth::identity(&headers);
    let csrf = auth::new_csrf_token();
    let body = build_dashboard(&state, &who, &csrf, None, None).await;
    html_with_csrf(StatusCode::OK, page("Crucible", Some(&who.email), &body), &csrf)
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
            &who,
            &csrf,
            None,
            Some("Your session token expired. Reload the page and submit again."),
        )
        .await;
        return html_with_csrf(
            StatusCode::BAD_REQUEST,
            page("Crucible", Some(&who.email), &body),
            &csrf,
        );
    }

    let bytes = match decode_paste(&form.mode, &form.content) {
        Ok(b) => b,
        Err(msg) => {
            let body = build_dashboard(&state, &who, &csrf, None, Some(&msg)).await;
            return html_with_csrf(
                StatusCode::BAD_REQUEST,
                page("Crucible", Some(&who.email), &body),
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
    let body = build_dashboard(&state, &who, &csrf, Some(&outcome), None).await;
    html_with_csrf(StatusCode::OK, page("Crucible", Some(&who.email), &body), &csrf)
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

// ===========================================================================
// GET /api/sample/{sha256} — sample detail (JSON)
// ===========================================================================

/// SSO-gated JSON detail. Returns the stored row plus the full finding list, re-derived
/// deterministically from the quarantined bytes (the bytes are inert input to the analyzer — never
/// executed). If the bytes are no longer in quarantine, only the stored metadata is returned.
pub async fn sample_detail(
    State(state): State<AppState>,
    Path(sha256): Path<String>,
) -> Response {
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
    who: &Identity,
    csrf: &str,
    result: Option<&ScanOutcome>,
    error: Option<&str>,
) -> String {
    let samples = state.store.list_samples().await;
    let iocs = state.store.list_iocs().await;
    let stats = state.store.stats().await;

    let banner = match (error, result) {
        (Some(msg), _) => format!(
            "<div class=\"alert alert-danger\" role=\"alert\">{}</div>",
            esc(msg)
        ),
        (None, Some(outcome)) => render_result(outcome),
        (None, None) => String::new(),
    };

    format!(
        r##"<div class="console__head">
  <h1>Crucible</h1>
  <p class="sub">Static upload threat analysis for {email}. Service clients submit to <code>POST /api/scan</code> with a bearer token; paste a sample below for ad-hoc triage. Samples are analyzed STATICALLY and never executed.</p>
</div>
{banner}
<div class="stat-grid">
  <div class="stat"><div class="stat__num">{total}</div><div class="stat__label">Samples</div></div>
  <div class="stat"><div class="stat__num stat__val--warn">{malicious}</div><div class="stat__label">Malicious</div></div>
  <div class="stat"><div class="stat__num">{suspicious}</div><div class="stat__label">Suspicious</div></div>
  <div class="stat"><div class="stat__num stat__val--ok">{clean}</div><div class="stat__label">Clean</div></div>
</div>
<div class="layout">
  <section class="card">
    <div class="card__head"><h2>Recent samples</h2></div>
    <div class="card__body--list">{sample_table}</div>
  </section>
  <div>
    <section class="card scan-box">
      <div class="card__head"><h2>Paste &amp; scan</h2></div>
      <div class="card__body">
        <form method="post" action="/scan">
          <input type="hidden" name="csrf_token" value="{csrf}">
          <div class="field">
            <label for="content">Sample content</label>
            <textarea id="content" name="content" placeholder="Paste text, a script, or hex bytes…" required></textarea>
          </div>
          <div class="field">
            <label for="mode">Interpret as</label>
            <select id="mode" name="mode">
              <option value="text">Text / script (UTF-8)</option>
              <option value="hex">Hex bytes</option>
            </select>
          </div>
          <div class="field">
            <label for="filename">Filename (optional)</label>
            <input type="text" id="filename" name="filename" maxlength="255" placeholder="e.g. invoice.pdf.exe" autocomplete="off">
          </div>
          <div class="actions"><button class="btn btn-primary" type="submit">Analyze</button></div>
        </form>
      </div>
    </section>
    <section class="card">
      <div class="card__head"><h2>Known-bad IOCs</h2></div>
      <div class="card__body">
        <form class="inline-form" method="post" action="/iocs">
          <input type="hidden" name="csrf_token" value="{csrf}">
          <div class="field">
            <label for="hash">Hash (sha256)</label>
            <input type="text" id="hash" name="hash" maxlength="128" placeholder="deadbeef…" autocomplete="off" required>
          </div>
          <div class="field">
            <label for="label">Label</label>
            <input type="text" id="label" name="label" maxlength="120" placeholder="e.g. Emotet dropper" autocomplete="off">
          </div>
          <div class="actions"><button class="btn btn-primary btn-sm" type="submit">Add IOC</button></div>
        </form>
        <div class="ioc-list">{ioc_list}</div>
      </div>
    </section>
  </div>
</div>"##,
        email = esc(&who.email),
        banner = banner,
        total = stats.total,
        malicious = stats.malicious,
        suspicious = stats.suspicious,
        clean = stats.clean,
        sample_table = render_samples(&samples),
        csrf = esc(csrf),
        ioc_list = render_iocs(&iocs),
    )
}

/// The verdict + findings card shown after a paste-scan.
fn render_result(outcome: &ScanOutcome) -> String {
    let s = &outcome.sample;
    let cached = if outcome.cached {
        " <span class=\"pill pill--meta\">cached</span>"
    } else {
        ""
    };
    let findings = if outcome.findings.is_empty() {
        "<p class=\"muted\">No heuristic findings — nothing notable in the static scan.</p>"
            .to_string()
    } else {
        outcome
            .findings
            .iter()
            .map(render_finding)
            .collect::<Vec<_>>()
            .join("")
    };
    format!(
        r##"<section class="card">
  <div class="card__head"><h2>Verdict {verdict}{cached}</h2></div>
  <div class="card__body">
    <p class="upstream-line"><span class="upstream-line__label">SHA-256</span> <code>{sha}</code></p>
    <p>
      <span class="pill pill--type">{type_}</span>
      <span class="pill pill--meta">{size}</span>
      <span class="pill pill--meta">entropy {entropy:.2}</span>
      <span class="pill pill--meta">score {score:.0}</span>
    </p>
    <div class="findings">{findings}</div>
  </div>
</section>"##,
        verdict = verdict_pill(&s.verdict),
        cached = cached,
        sha = esc(&s.sha256),
        type_ = esc(&s.file_type),
        size = esc(&human_size(s.size)),
        entropy = s.entropy,
        score = s.score,
        findings = findings,
    )
}

fn render_finding(f: &Finding) -> String {
    format!(
        r##"<div class="finding"><span class="sev {sev_class}">{sev}</span><span><span class="finding__type">{type_}</span> — <span class="finding__detail">{detail}</span></span></div>"##,
        sev_class = sev_class(f.severity),
        sev = f.severity.as_str(),
        type_ = esc(&f.type_),
        detail = esc(&f.detail),
    )
}

fn render_samples(samples: &[Sample]) -> String {
    if samples.is_empty() {
        return "<div class=\"log-empty\">No samples yet. Submissions to <code>/api/scan</code> and paste-scans appear here.</div>".to_string();
    }
    let rows = samples
        .iter()
        .map(|s| {
            format!(
                r##"<tr>
  <td><code>{sha}</code></td>
  <td>{name}</td>
  <td><span class="pill pill--type">{type_}</span></td>
  <td>{size}</td>
  <td>{entropy:.2}</td>
  <td>{verdict}</td>
  <td class="log__when">{when}</td>
  <td><a class="btn btn-ghost btn-sm" href="/api/sample/{full_sha}">JSON</a></td>
</tr>"##,
                sha = esc(&short(&s.sha256, 12)),
                name = esc(&s.filename),
                type_ = esc(&s.file_type),
                size = esc(&human_size(s.size)),
                entropy = s.entropy,
                verdict = verdict_pill(&s.verdict),
                when = esc(&fmt_ts(s.created_at)),
                full_sha = esc(&s.sha256),
            )
        })
        .collect::<Vec<_>>()
        .join("");
    format!(
        r##"<table class="sample-table">
  <thead><tr><th>SHA-256</th><th>Name</th><th>Type</th><th>Size</th><th>Entropy</th><th>Verdict</th><th>When</th><th></th></tr></thead>
  <tbody>{rows}</tbody>
</table>"##,
    )
}

fn render_iocs(iocs: &[Ioc]) -> String {
    if iocs.is_empty() {
        return "<p class=\"muted\">No IOC hashes yet. Add a known-bad sha256 to force a malicious verdict on match.</p>".to_string();
    }
    iocs.iter()
        .map(|i| {
            format!(
                r##"<div class="ioc-item"><code>{hash}</code><span>{label}</span></div>"##,
                hash = esc(&short(&i.hash, 16)),
                label = esc(&i.label),
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

fn verdict_pill(verdict: &str) -> String {
    let class = match Verdict::from_str(verdict) {
        Verdict::Malicious => "verdict--malicious",
        Verdict::Suspicious => "verdict--suspicious",
        Verdict::Clean => "verdict--clean",
    };
    format!("<span class=\"verdict {class}\">{}</span>", esc(verdict))
}

fn sev_class(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "sev--critical",
        Severity::High => "sev--high",
        Severity::Medium => "sev--medium",
        Severity::Low => "sev--low",
        Severity::Info => "sev--info",
    }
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
        hex::decode(&compact).map_err(|_| {
            "Hex input contains non-hex characters (use 0-9 a-f).".to_string()
        })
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

    #[test]
    fn decode_hex_and_text() {
        assert_eq!(decode_paste("hex", "4d 5a 90 00").unwrap(), vec![0x4D, 0x5A, 0x90, 0x00]);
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
