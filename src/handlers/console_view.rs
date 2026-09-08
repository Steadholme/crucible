//! Authority-free HTML rendering for the Crucible console.
//!
//! This module accepts plain domain rows and a borrowed result view. It deliberately owns no
//! application state and has no access to auth, CSRF, quarantine, audit, storage, HTTP headers, or
//! response construction.

use super::{esc, fmt_ts, human_size, short};
use crate::engine::{Finding, Severity, Verdict};
use crate::model::{Ioc, Sample, SampleStats};

/// Borrowed presentation input for a completed static scan.
pub(crate) struct ResultView<'a> {
    pub verdict: &'a str,
    pub cached: bool,
    pub sha256: &'a str,
    pub file_type: &'a str,
    pub size: i64,
    pub entropy: f64,
    pub score: f64,
    pub findings: &'a [Finding],
}

/// Render the dashboard body from already-loaded data.
pub(crate) fn render_dashboard(
    csrf: &str,
    samples: &[Sample],
    iocs: &[Ioc],
    stats: SampleStats,
    result: Option<&ResultView<'_>>,
    error: Option<&str>,
) -> String {
    let banner = match (error, result) {
        (Some(msg), _) => format!(
            r##"<div class="banner banner--down" role="alert"><span class="banner__msg">{}</span></div>"##,
            esc(msg)
        ),
        (None, Some(result)) => render_result(result),
        (None, None) => String::new(),
    };

    format!(
        r##"<div class="pagehead">
  <div class="pagehead__titles"><h1>Console</h1></div>
</div>
{banner}
<div class="stat-grid">
  <div class="stat stat--total"><div class="stat__num">{total}</div><div class="stat__label">Samples</div></div>
  <div class="stat stat--malicious"><div class="stat__num">{malicious}</div><div class="stat__label">Malicious</div></div>
  <div class="stat stat--suspicious"><div class="stat__num">{suspicious}</div><div class="stat__label">Suspicious</div></div>
  <div class="stat stat--clean"><div class="stat__num">{clean}</div><div class="stat__label">Clean</div></div>
</div>
<div class="layout">
  <section class="card" aria-labelledby="recent-h">
    <div class="card__head"><h2 id="recent-h">Recent samples</h2><span class="card__count">{shown}</span></div>
    {sample_table}
  </section>
  <div class="stack">
    <section class="card scan-box" aria-labelledby="scan-h">
      <div class="card__head"><h2 id="scan-h">Paste &amp; scan</h2></div>
      <form method="post" action="/scan">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <div class="scan-modes">
          <label class="mode-chip"><input class="sr-only" type="radio" name="mode" value="text" checked> Text / script</label>
          <label class="mode-chip"><input class="sr-only" type="radio" name="mode" value="hex"> Hex bytes</label>
        </div>
        <div class="card__pad">
          <label class="sr-only" for="content">Sample content</label>
          <textarea class="scan-area" id="content" name="content" placeholder="Paste text, a script, or hex bytes…" required></textarea>
        </div>
        <div class="scan-foot">
          <label class="sr-only" for="filename">Filename</label>
          <input class="scan-name" type="text" id="filename" name="filename" maxlength="255" placeholder="Filename (optional) — e.g. invoice.pdf.exe" autocomplete="off">
          <button class="btn btn-primary" type="submit">Analyze</button>
        </div>
      </form>
      <p class="card__caption card__caption--foot">Bytes are read, never executed. Every submission is quarantined and hashed.</p>
    </section>
    <section class="card" aria-labelledby="ioc-h">
      <div class="card__head"><h2 id="ioc-h">Known-bad IOCs</h2><span class="card__count">{ioc_count}</span></div>
      {ioc_list}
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
      <p class="card__caption card__caption--foot">A hash on this list forces a malicious verdict on match. Removing one changes future scans only.</p>
    </section>
  </div>
</div>"##,
        banner = banner,
        total = stats.total,
        malicious = stats.malicious,
        suspicious = stats.suspicious,
        clean = stats.clean,
        shown = samples.len(),
        ioc_count = iocs.len(),
        sample_table = render_samples(samples),
        csrf = esc(csrf),
        ioc_list = render_iocs(iocs, csrf),
    )
}

/// The verdict + findings card shown after a paste-scan.
fn render_result(result: &ResultView<'_>) -> String {
    let cached = if result.cached {
        " <span class=\"pill pill--meta\">cached</span>"
    } else {
        ""
    };
    let findings = if result.findings.is_empty() {
        "<p class=\"muted\">No heuristic findings — nothing notable in the static scan.</p>"
            .to_string()
    } else {
        result
            .findings
            .iter()
            .map(render_finding)
            .collect::<Vec<_>>()
            .join("")
    };
    format!(
        r##"<section class="card">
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
        <span class="pill pill--meta">score {score:.0}</span>{cached}
      </div>
      <div class="findings">{findings}</div>
      <div class="actions">
        <a class="btn btn-secondary btn-sm" href="/api/sample/{sha}">Download JSON</a>
        <a class="btn btn-secondary btn-sm" href="/sample/{sha}">Open sample</a>
      </div>
    </div>
  </div>
</section>"##,
        vclass = verdict_class(result.verdict),
        verdict = esc(result.verdict),
        cached = cached,
        sha = esc(result.sha256),
        type_ = esc(result.file_type),
        size = esc(&human_size(result.size)),
        entropy = result.entropy,
        score = result.score,
        findings = findings,
    )
}

fn render_finding(finding: &Finding) -> String {
    format!(
        r##"<div class="finding"><span class="sev {sev_class}">{sev}</span><span class="finding__body"><span class="finding__type">{type_}</span><span class="finding__detail">{detail}</span></span></div>"##,
        sev_class = sev_class(finding.severity),
        sev = finding.severity.as_str(),
        type_ = esc(&finding.type_),
        detail = esc(&finding.detail),
    )
}

fn render_samples(samples: &[Sample]) -> String {
    render_sample_table(samples, false)
}

/// The sample table. The console shows the five columns the design calls for (sample, type,
/// entropy, verdict, when); the Samples page adds size and the JSON link, which have room there.
fn render_sample_table(samples: &[Sample], wide: bool) -> String {
    if samples.is_empty() {
        return "<div class=\"empty-tile\">No samples yet. Submissions to <code>/api/scan</code> and paste-scans appear here.</div>".to_string();
    }
    let rows = samples
        .iter()
        .map(|sample| {
            let size = if wide {
                format!(
                    r##"<td class="s-num">{}</td>"##,
                    esc(&human_size(sample.size))
                )
            } else {
                String::new()
            };
            let json = if wide {
                format!(
                    r##"<td><a class="btn btn-ghost btn-sm" href="/api/sample/{}">JSON</a></td>"##,
                    esc(&sample.sha256)
                )
            } else {
                String::new()
            };
            format!(
                r##"<tr>
  <td><span class="s-name"><a href="/sample/{full_sha}" title="{full_sha}">{name}</a></span></td>
  <td><span class="pill pill--type">{type_}</span></td>{size}
  <td>{entropy}</td>
  <td>{verdict}</td>
  <td class="s-when">{when}</td>{json}
</tr>"##,
                name = esc(&sample.filename),
                type_ = esc(&sample.file_type),
                size = size,
                entropy = entropy_meter(sample.entropy, &sample.verdict),
                verdict = verdict_pill(&sample.verdict),
                when = esc(&fmt_ts(sample.created_at)),
                full_sha = esc(&sample.sha256),
                json = json,
            )
        })
        .collect::<Vec<_>>()
        .join("");
    let head = if wide {
        "<th>Sample</th><th>Type</th><th>Size</th><th>Entropy</th><th>Verdict</th><th>When</th><th></th>"
    } else {
        "<th>Sample</th><th>Type</th><th>Entropy</th><th>Verdict</th><th>When</th>"
    };
    format!(
        r##"<div class="table-scroll"><table class="sample-table">
  <thead><tr>{head}</tr></thead>
  <tbody>{rows}</tbody>
</table></div>"##,
    )
}

/// Entropy as a meter plus its number — a bare figure between 0 and 8 reads as nothing on its own.
fn entropy_meter(entropy: f64, verdict: &str) -> String {
    let pct = ((entropy / 8.0) * 100.0).clamp(0.0, 100.0);
    format!(
        r##"<span class="meter meter--{class}"><span class="meter__track"><span class="meter__fill" style="width:{pct:.0}%"></span></span><span class="meter__val">{entropy:.2}</span></span>"##,
        class = verdict_class(verdict),
        pct = pct,
        entropy = entropy,
    )
}

fn render_iocs(iocs: &[Ioc], csrf: &str) -> String {
    if iocs.is_empty() {
        return "<p class=\"card__caption\">No IOC hashes yet. Add a known-bad sha256 to force a malicious verdict on match.</p>".to_string();
    }
    let rows = iocs
        .iter()
        .map(|ioc| {
            format!(
                r##"<div class="ioc-item"><code title="{full}">{hash}</code><span class="ioc-item__label">{label}</span><span class="ioc-item__added">{added}</span><form method="post" action="/iocs/remove"><input type="hidden" name="csrf_token" value="{csrf}"><input type="hidden" name="hash" value="{full}"><button class="btn btn-ghost btn-sm" type="submit">Remove</button></form></div>"##,
                full = esc(&ioc.hash),
                hash = esc(&short(&ioc.hash, 16)),
                label = esc(&ioc.label),
                added = esc(&fmt_ts(ioc.created_at)),
                csrf = esc(csrf),
            )
        })
        .collect::<Vec<_>>()
        .join("");
    format!(r##"<div class="ioc-list">{rows}</div>"##)
}

fn verdict_pill(verdict: &str) -> String {
    format!(
        "<span class=\"vpill verdict--{class}\">{}</span>",
        esc(verdict),
        class = verdict_class(verdict),
    )
}

/// The verdict word mapped to its colour class. An unknown word reads as clean, matching
/// [`Verdict::from_str`], so a malformed row never masquerades as a threat.
fn verdict_class(verdict: &str) -> &'static str {
    match Verdict::from_str(verdict) {
        Verdict::Malicious => "malicious",
        Verdict::Suspicious => "suspicious",
        Verdict::Clean => "clean",
    }
}

/// Re-exports for the standalone console pages, which render the same rows.
pub(crate) fn render_samples_public(samples: &[Sample]) -> String {
    render_sample_table(samples, true)
}

pub(crate) fn render_iocs_public(iocs: &[Ioc], csrf: &str) -> String {
    render_iocs(iocs, csrf)
}

pub(crate) fn verdict_class_public(verdict: &str) -> &'static str {
    verdict_class(verdict)
}

/// The finding list, or the statement that a static scan turned nothing up.
pub(crate) fn render_findings_public(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "<p class=\"muted\">No heuristic findings — nothing notable in the static scan.</p>"
            .to_string();
    }
    format!(
        r##"<div class="findings">{}</div>"##,
        findings.iter().map(render_finding).collect::<String>()
    )
}

fn sev_class(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "sev--critical",
        Severity::High => "sev--high",
        Severity::Medium => "sev--medium",
        Severity::Low => "sev--low",
        Severity::Info => "sev--info",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn result_view<'a>(
        sample: &'a Sample,
        findings: &'a [Finding],
        cached: bool,
    ) -> ResultView<'a> {
        ResultView {
            verdict: &sample.verdict,
            cached,
            sha256: &sample.sha256,
            file_type: &sample.file_type,
            size: sample.size,
            entropy: sample.entropy,
            score: sample.score,
            findings,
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

    #[test]
    fn render_result_cached_pill() {
        let sample = sample("malicious");
        let findings = [finding(Severity::High)];
        let html = render_result(&result_view(&sample, &findings, true));
        assert!(html.contains(" <span class=\"pill pill--meta\">cached</span>"));
        assert_eq!(byte_fingerprint(&html), 13_466_670_102_139_817_659);
    }

    #[test]
    fn render_result_not_cached() {
        let sample = sample("malicious");
        let findings = [finding(Severity::High)];
        let html = render_result(&result_view(&sample, &findings, false));
        assert!(!html.contains(">cached</span>"));
        assert_eq!(byte_fingerprint(&html), 7_631_111_723_034_265_974);
    }

    #[test]
    fn render_result_no_findings() {
        let sample = sample("malicious");
        let html = render_result(&result_view(&sample, &[], false));
        assert!(html.contains(
            "<p class=\"muted\">No heuristic findings — nothing notable in the static scan.</p>"
        ));
        assert_eq!(byte_fingerprint(&html), 8_857_583_377_994_664_173);
    }

    #[test]
    fn render_result_with_findings() {
        let sample = sample("malicious");
        let findings = [finding(Severity::Critical)];
        let html = render_result(&result_view(&sample, &findings, false));
        assert!(html.contains("SHA-256"));
        assert!(html.contains("entropy 7.12"));
        assert!(html.contains("score 45"));
        assert!(html.contains("macro&lt;script&gt;"));
        assert_eq!(byte_fingerprint(&html), 15_277_402_981_438_245_046);
    }

    #[test]
    fn render_finding_all_severities() {
        let html = [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ]
        .into_iter()
        .map(|severity| render_finding(&finding(severity)))
        .collect::<String>();

        for class in [
            "sev--info",
            "sev--low",
            "sev--medium",
            "sev--high",
            "sev--critical",
        ] {
            assert!(html.contains(class));
        }
        assert!(!html.contains("<script>"));
        assert_eq!(byte_fingerprint(&html), 17_903_714_483_277_876_347);
    }

    #[test]
    fn verdict_pill_all_verdicts() {
        let html = ["clean", "suspicious", "malicious", "<x>"]
            .into_iter()
            .map(verdict_pill)
            .collect::<String>();

        assert!(html.contains("verdict--clean\">clean"));
        assert!(html.contains("verdict--suspicious\">suspicious"));
        assert!(html.contains("verdict--malicious\">malicious"));
        assert!(html.contains("verdict--clean\">&lt;x&gt;"));
        assert_eq!(byte_fingerprint(&html), 16_729_818_576_064_255_263);
    }

    #[test]
    fn render_samples_table_and_escaping() {
        let empty = render_samples(&[]);
        // The console table carries five columns; the Samples page adds size and the JSON link.
        let populated = render_samples(&[sample("suspicious")]);
        let wide = render_sample_table(&[sample("suspicious")], true);
        let html = format!("{empty}|{populated}|{wide}");

        assert!(empty.contains("empty-tile"));
        assert!(populated.contains("<table class=\"sample-table\">"));
        assert!(populated.contains("1970-01-01 00:00:00Z"));
        assert!(populated.contains("probe&lt;&quot;&amp;&#x27;&gt;.bin"));
        assert!(populated
            .contains("/sample/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
        assert!(!populated.contains("2.0 KB"), "size is a wide-table column");
        assert!(wide.contains("2.0 KB"));
        assert!(wide.contains(
            "/api/sample/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!populated.contains("<script>"));
        assert!(!wide.contains("<script>"));
        assert_eq!(byte_fingerprint(&html), 7_013_482_340_990_656_616);
    }

    #[test]
    fn render_iocs_list_and_escaping() {
        let empty = render_iocs(&[], "tok");
        let populated = render_iocs(
            &[Ioc {
                hash: "fedcba9876543210fedcba9876543210".to_string(),
                label: "ioc<script>&\"'".to_string(),
                created_at: 1,
            }],
            "tok",
        );
        let html = format!("{empty}|{populated}");

        assert!(empty.contains("No IOC hashes yet."));
        assert!(populated.contains("<div class=\"ioc-item\">"));
        assert!(populated.contains("fedcba9876543210"));
        assert!(populated.contains("ioc&lt;script&gt;&amp;&quot;&#x27;"));
        assert!(!populated.contains("<script>"));
        assert_eq!(byte_fingerprint(&html), 10_118_911_319_319_827_059);
    }
}
