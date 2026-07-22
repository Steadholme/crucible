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
    email: &str,
    csrf: &str,
    samples: &[Sample],
    iocs: &[Ioc],
    stats: SampleStats,
    result: Option<&ResultView<'_>>,
    error: Option<&str>,
) -> String {
    let banner = match (error, result) {
        (Some(msg), _) => format!(
            "<div class=\"alert alert-danger\" role=\"alert\">{}</div>",
            esc(msg)
        ),
        (None, Some(result)) => render_result(result),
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
        email = esc(email),
        banner = banner,
        total = stats.total,
        malicious = stats.malicious,
        suspicious = stats.suspicious,
        clean = stats.clean,
        sample_table = render_samples(samples),
        csrf = esc(csrf),
        ioc_list = render_iocs(iocs),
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
        verdict = verdict_pill(result.verdict),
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
        r##"<div class="finding"><span class="sev {sev_class}">{sev}</span><span><span class="finding__type">{type_}</span> — <span class="finding__detail">{detail}</span></span></div>"##,
        sev_class = sev_class(finding.severity),
        sev = finding.severity.as_str(),
        type_ = esc(&finding.type_),
        detail = esc(&finding.detail),
    )
}

fn render_samples(samples: &[Sample]) -> String {
    if samples.is_empty() {
        return "<div class=\"log-empty\">No samples yet. Submissions to <code>/api/scan</code> and paste-scans appear here.</div>".to_string();
    }
    let rows = samples
        .iter()
        .map(|sample| {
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
                sha = esc(&short(&sample.sha256, 12)),
                name = esc(&sample.filename),
                type_ = esc(&sample.file_type),
                size = esc(&human_size(sample.size)),
                entropy = sample.entropy,
                verdict = verdict_pill(&sample.verdict),
                when = esc(&fmt_ts(sample.created_at)),
                full_sha = esc(&sample.sha256),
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
        .map(|ioc| {
            format!(
                r##"<div class="ioc-item"><code>{hash}</code><span>{label}</span></div>"##,
                hash = esc(&short(&ioc.hash, 16)),
                label = esc(&ioc.label),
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
        assert_eq!(byte_fingerprint(&html), 10_352_797_913_757_376_035);
    }

    #[test]
    fn render_result_not_cached() {
        let sample = sample("malicious");
        let findings = [finding(Severity::High)];
        let html = render_result(&result_view(&sample, &findings, false));
        assert!(!html.contains(">cached</span>"));
        assert_eq!(byte_fingerprint(&html), 5_298_573_277_655_743_984);
    }

    #[test]
    fn render_result_no_findings() {
        let sample = sample("malicious");
        let html = render_result(&result_view(&sample, &[], false));
        assert!(html.contains(
            "<p class=\"muted\">No heuristic findings — nothing notable in the static scan.</p>"
        ));
        assert_eq!(byte_fingerprint(&html), 6_756_305_147_836_458_661);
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
        assert_eq!(byte_fingerprint(&html), 10_614_579_901_945_291_648);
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
        assert_eq!(byte_fingerprint(&html), 9_124_891_495_133_445_255);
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
        assert_eq!(byte_fingerprint(&html), 847_555_865_768_459_951);
    }

    #[test]
    fn render_samples_table_and_escaping() {
        let empty = render_samples(&[]);
        let populated = render_samples(&[sample("suspicious")]);
        let html = format!("{empty}|{populated}");

        assert!(empty.contains("log-empty"));
        assert!(populated.contains("<table class=\"sample-table\">"));
        assert!(populated.contains("0123456789ab"));
        assert!(populated.contains("2.0 KB"));
        assert!(populated.contains("1970-01-01 00:00:00Z"));
        assert!(populated.contains(
            "/api/sample/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(populated.contains("probe&lt;&quot;&amp;&#x27;&gt;.bin"));
        assert!(!populated.contains("<script>"));
        assert_eq!(byte_fingerprint(&html), 1_692_114_963_039_771_949);
    }

    #[test]
    fn render_iocs_list_and_escaping() {
        let empty = render_iocs(&[]);
        let populated = render_iocs(&[Ioc {
            hash: "fedcba9876543210fedcba9876543210".to_string(),
            label: "ioc<script>&\"'".to_string(),
            created_at: 1,
        }]);
        let html = format!("{empty}|{populated}");

        assert!(empty.contains("No IOC hashes yet."));
        assert!(populated.contains("<div class=\"ioc-item\">"));
        assert!(populated.contains("fedcba9876543210"));
        assert!(populated.contains("ioc&lt;script&gt;&amp;&quot;&#x27;"));
        assert!(!populated.contains("<script>"));
        assert_eq!(byte_fingerprint(&html), 1_946_316_019_465_984_012);
    }
}
