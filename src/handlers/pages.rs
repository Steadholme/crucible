//! The Samples, IOCs, API and Sample-detail console pages.
//!
//! Every one of these is a read view over the same store the console dashboard uses; the only
//! mutation reachable from here is the CSRF-guarded IOC removal, which lives in
//! [`crate::handlers::console`]. Sample-supplied text (filenames, IOC labels, finding detail) is
//! escaped on render exactly as it is on the dashboard.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::auth;
use crate::engine::{self, Finding};
use crate::handlers::console_view;
use crate::handlers::{esc, fmt_ts, html_with_csrf, human_size, page, short, theme_of};
use crate::model::Sample;
use crate::AppState;

/// Filter state for the samples list. Both are optional; an unknown value simply matches nothing,
/// so a hand-edited query string can never widen the view.
#[derive(Debug, Default, Deserialize)]
pub struct SamplesQuery {
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub verdict: String,
}

/// `GET /samples` — every recorded sample, filtered by free text and verdict.
pub async fn samples_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SamplesQuery>,
) -> Response {
    let who = auth::identity(&headers);
    let csrf = auth::new_csrf_token();
    let all = state.store.list_samples().await;

    let needle = query.q.trim().to_lowercase();
    let verdict = query.verdict.trim().to_lowercase();
    let shown: Vec<Sample> = all
        .iter()
        .filter(|sample| verdict.is_empty() || sample.verdict.eq_ignore_ascii_case(&verdict))
        .filter(|sample| {
            needle.is_empty()
                || sample.filename.to_lowercase().contains(&needle)
                || sample.sha256.to_lowercase().contains(&needle)
                || sample.file_type.to_lowercase().contains(&needle)
        })
        .cloned()
        .collect();

    let counts = |want: &str| all.iter().filter(|s| s.verdict == want).count();
    let chips = [
        ("", "All", all.len()),
        ("malicious", "Malicious", counts("malicious")),
        ("suspicious", "Suspicious", counts("suspicious")),
        ("clean", "Clean", counts("clean")),
    ]
    .iter()
    .map(|(value, label, count)| {
        let href = if value.is_empty() {
            "/samples".to_string()
        } else {
            format!("/samples?verdict={value}")
        };
        format!(
            r##"<a class="fchip{active}" href="{href}">{label} <span class="fchip__n">{count}</span></a>"##,
            active = if verdict.as_str() == *value { " is-active" } else { "" },
            href = href,
            label = esc(label),
            count = count,
        )
    })
    .collect::<String>();

    let body = format!(
        r##"<div class="pagehead">
  <div class="pagehead__titles"><h1>Samples</h1></div>
</div>
<section class="card" aria-labelledby="samples-h">
  <div class="card__head"><h2 id="samples-h">Recorded samples</h2><span class="card__count">{shown} of {total}</span></div>
  <form class="filterbar" method="get" action="/samples" role="search">
    <div class="filterbar__field filterbar__field--grow">
      <label for="q">Search</label>
      <input id="q" type="search" name="q" value="{q}" placeholder="Filename, hash or type">
    </div>
    <div class="filterbar__actions"><button class="btn btn-primary" type="submit">Search</button></div>
  </form>
  <div class="filter-chips">{chips}</div>
  {table}
</section>"##,
        shown = shown.len(),
        total = all.len(),
        q = esc(query.q.trim()),
        chips = chips,
        table = console_view::render_samples_public(&shown),
    );
    html_with_csrf(
        StatusCode::OK,
        page(
            "Samples",
            "/samples",
            theme_of(&headers),
            Some(&who.email),
            &body,
        ),
        &csrf,
    )
}

/// `GET /iocs` — the known-bad hash list with its add form and the match rules.
pub async fn iocs_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let who = auth::identity(&headers);
    let csrf = auth::new_csrf_token();
    let iocs = state.store.list_iocs().await;

    let body = format!(
        r##"<div class="pagehead">
  <div class="pagehead__titles"><h1>IOCs</h1></div>
</div>
<div class="layout">
  <section class="card" aria-labelledby="ioc-list-h">
    <div class="card__head"><h2 id="ioc-list-h">Known-bad hashes</h2><span class="card__count">{count}</span></div>
    {list}
    <form class="inline-form" method="post" action="/iocs">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <div class="field-row">
        <div class="field">
          <label for="hash">Hash (sha256)</label>
          <input type="text" id="hash" name="hash" maxlength="128" placeholder="deadbeef…" autocomplete="off" required>
        </div>
        <div class="field">
          <label for="label">Label</label>
          <input type="text" id="label" name="label" maxlength="120" placeholder="e.g. Emotet dropper" autocomplete="off">
        </div>
        <button class="btn btn-primary" type="submit">Add IOC</button>
      </div>
    </form>
  </section>
  <section class="card" aria-labelledby="onmatch-h">
    <div class="card__head"><h2 id="onmatch-h">On match</h2></div>
    <dl class="defs">
      <div class="defs__row"><dt class="defs__term">Verdict</dt><dd class="defs__value">malicious</dd></div>
      <div class="defs__row"><dt class="defs__term">Finding</dt><dd class="defs__value mono">known_signature</dd></div>
      <div class="defs__row"><dt class="defs__term">Severity</dt><dd class="defs__value">critical</dd></div>
      <div class="defs__row"><dt class="defs__term">Compared against</dt><dd class="defs__value">the sha256 of the submitted bytes</dd></div>
      <div class="defs__row"><dt class="defs__term">Removal</dt><dd class="defs__value">changes future scans only</dd></div>
    </dl>
  </section>
</div>"##,
        count = iocs.len(),
        list = console_view::render_iocs_public(&iocs, &csrf),
        csrf = esc(&csrf),
    );
    html_with_csrf(
        StatusCode::OK,
        page("IOCs", "/iocs", theme_of(&headers), Some(&who.email), &body),
        &csrf,
    )
}

/// `GET /api` — the service-token scan API, stated as definitions plus request and response bodies.
pub async fn api_page(headers: HeaderMap) -> Response {
    let who = auth::identity(&headers);
    let csrf = auth::new_csrf_token();
    let body = format!(
        r##"<div class="pagehead">
  <div class="pagehead__titles"><h1>API</h1></div>
</div>
<div class="layout">
  <div class="stack">
    <section class="card" aria-labelledby="scan-api-h">
      <div class="card__head"><h2 id="scan-api-h">POST /api/scan</h2></div>
      <dl class="defs">
        <div class="defs__row"><dt class="defs__term">Auth</dt><dd class="defs__value mono">Authorization: Bearer &lt;service token&gt;</dd></div>
        <div class="defs__row"><dt class="defs__term">Body</dt><dd class="defs__value mono">multipart/form-data · field <code>file</code></dd></div>
        <div class="defs__row"><dt class="defs__term">Returns</dt><dd class="defs__value">verdict, score, findings, sha256</dd></div>
        <div class="defs__row"><dt class="defs__term">Dedup</dt><dd class="defs__value">a known sha256 returns the cached verdict</dd></div>
        <div class="defs__row"><dt class="defs__term">Execution</dt><dd class="defs__value">none — bytes are read, never run</dd></div>
      </dl>
      <div class="card__pad">
        <pre class="hexdump" aria-label="Example request">curl -sS https://detonate.w33d.xyz/api/scan \
  -H "Authorization: Bearer $CRUCIBLE_TOKEN" \
  -F file=@invoice.pdf.exe</pre>
      </div>
    </section>
    <section class="card" aria-labelledby="sample-api-h">
      <div class="card__head"><h2 id="sample-api-h">GET /api/sample/{{sha256}}</h2></div>
      <dl class="defs">
        <div class="defs__row"><dt class="defs__term">Auth</dt><dd class="defs__value">gateway SSO session</dd></div>
        <div class="defs__row"><dt class="defs__term">Returns</dt><dd class="defs__value">the stored row plus the full finding list</dd></div>
        <div class="defs__row"><dt class="defs__term">Findings</dt><dd class="defs__value">re-derived from the quarantined bytes when still held</dd></div>
        <div class="defs__row"><dt class="defs__term">Missing bytes</dt><dd class="defs__value">metadata only, <code>quarantined: false</code></dd></div>
      </dl>
    </section>
  </div>
  <section class="card" aria-labelledby="token-h">
    <div class="card__head"><h2 id="token-h">Service token</h2></div>
    <dl class="defs">
      <div class="defs__row"><dt class="defs__term">Issued by</dt><dd class="defs__value">an estate administrator</dd></div>
      <div class="defs__row"><dt class="defs__term">Carried in</dt><dd class="defs__value mono">Authorization: Bearer</dd></div>
      <div class="defs__row"><dt class="defs__term">Shown here</dt><dd class="defs__value">never — this page states the shape, not the secret</dd></div>
      <div class="defs__row"><dt class="defs__term">Signed in as</dt><dd class="defs__value">{email}</dd></div>
    </dl>
  </section>
</div>"##,
        email = esc(&who.email),
    );
    html_with_csrf(
        StatusCode::OK,
        page("API", "/api", theme_of(&headers), Some(&who.email), &body),
        &csrf,
    )
}

/// `GET /sample/{{sha256}}` — the HTML view of one recorded sample.
pub async fn sample_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(sha256): Path<String>,
) -> Response {
    let who = auth::identity(&headers);
    let csrf = auth::new_csrf_token();
    let sha: String = sha256
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    let Some(sample) = state.store.get_sample(&sha).await else {
        let (status, html) = crate::handlers::render_error(
            StatusCode::NOT_FOUND,
            "No such sample",
            "That hash is not in the sample store.",
            Some(&who.email),
        );
        return (status, html).into_response();
    };

    // Findings are re-derived from the quarantined bytes; when the bytes are gone only the stored
    // counters remain, and the page says so rather than implying a clean re-scan.
    let (findings, quarantined): (Vec<Finding>, bool) =
        match state.quarantine.load(&sample.sha256).await {
            Some(bytes) => {
                let mut analysis = engine::analyze(&bytes, &sample.filename);
                if let Some(ioc) = state.store.get_ioc(&sample.sha256).await {
                    engine::apply_ioc(&mut analysis.findings, &ioc.label);
                }
                (analysis.findings, true)
            }
            None => (Vec::new(), false),
        };

    let body = format!(
        r##"<nav class="crumb" aria-label="Breadcrumb">
  <a href="/samples">Samples</a>
  <span class="crumb__sep" aria-hidden="true">/</span>
  <span class="crumb__here">{short_sha}</span>
</nav>
<div class="pagehead">
  <div class="pagehead__titles"><h1>{name}</h1></div>
  <div class="pagehead__actions"><a class="btn btn-secondary" href="/api/sample/{sha}">Download JSON</a></div>
</div>
<div class="layout">
  <div class="stack">
    <section class="card">
      <div class="verdict-wrap">
        <div class="verdict-tile verdict--{vclass}">
          <div class="verdict-tile__label">Verdict</div>
          <div class="verdict-tile__word">{verdict}</div>
          <div class="verdict-tile__score">score <b>{score:.0}</b> / 100</div>
        </div>
        <div class="verdict-body">
          <p class="upstream-line"><span class="upstream-line__label">SHA-256</span> <code>{sha}</code></p>
          <div class="tags">
            <span class="pill pill--type">{type_}</span>
            <span class="pill pill--meta">{size}</span>
            <span class="pill pill--meta">entropy {entropy:.2}</span>
          </div>
        </div>
      </div>
    </section>
    <section class="card" aria-labelledby="findings-h">
      <div class="card__head"><h2 id="findings-h">Findings</h2><span class="card__count">{finding_count}</span></div>
      <div class="card__pad">{findings}</div>
      <p class="card__caption card__caption--foot">{provenance}</p>
    </section>
  </div>
  <section class="card" aria-labelledby="sample-facts-h">
    <div class="card__head"><h2 id="sample-facts-h">Sample</h2></div>
    <dl class="defs">
      <div class="defs__row"><dt class="defs__term">Filename</dt><dd class="defs__value">{name}</dd></div>
      <div class="defs__row"><dt class="defs__term">Type</dt><dd class="defs__value mono">{type_}</dd></div>
      <div class="defs__row"><dt class="defs__term">Size</dt><dd class="defs__value">{size}</dd></div>
      <div class="defs__row"><dt class="defs__term">Entropy</dt><dd class="defs__value">{entropy:.2} / 8</dd></div>
      <div class="defs__row"><dt class="defs__term">Recorded findings</dt><dd class="defs__value">{stored_findings}</dd></div>
      <div class="defs__row"><dt class="defs__term">Submitted by</dt><dd class="defs__value">{submitted_by}</dd></div>
      <div class="defs__row"><dt class="defs__term">First seen</dt><dd class="defs__value">{when}</dd></div>
      <div class="defs__row"><dt class="defs__term">Bytes held</dt><dd class="defs__value">{held}</dd></div>
    </dl>
  </section>
</div>"##,
        short_sha = esc(&short(&sample.sha256, 16)),
        name = esc(&sample.filename),
        sha = esc(&sample.sha256),
        vclass = console_view::verdict_class_public(&sample.verdict),
        verdict = esc(&sample.verdict),
        score = sample.score,
        type_ = esc(&sample.file_type),
        size = esc(&human_size(sample.size)),
        entropy = sample.entropy,
        finding_count = findings.len(),
        findings = console_view::render_findings_public(&findings),
        provenance = if quarantined {
            "Re-derived from the quarantined bytes at render time."
        } else {
            "The bytes are no longer in quarantine — only the recorded counters remain."
        },
        stored_findings = sample.findings,
        submitted_by = esc(&sample.submitted_by),
        when = esc(&fmt_ts(sample.created_at)),
        held = if quarantined { "yes" } else { "no" },
    );
    html_with_csrf(
        StatusCode::OK,
        page(
            &sample.filename,
            "/samples",
            theme_of(&headers),
            Some(&who.email),
            &body,
        ),
        &csrf,
    )
}
