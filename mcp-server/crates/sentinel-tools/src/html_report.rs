//! Standalone HTML report export.
//!
//! The document is fully self-contained (inline CSS only, no scripts, no
//! external assets), carries a strict CSP meta tag, and escapes every
//! target-derived string (INV-4).

use std::fmt::Write as _;

use sentinel_core::{Evidence, Finding, UntrustedContent};
use sentinel_store::SessionStore;

use crate::redact::redact_sensitive;

const STYLE: &str = r#"
:root { color-scheme: light dark; --bg:#f7f8fa; --card:#fff; --text:#1c2330; --muted:#5b6577; --border:#dde2ea; --critical:#8b0000; --high:#c0392b; --medium:#d68910; --low:#2471a3; --info:#566573; }
@media (prefers-color-scheme: dark) { :root { --bg:#10141b; --card:#171d27; --text:#e6eaf0; --muted:#9aa6b8; --border:#273041; } }
* { box-sizing: border-box; }
body { margin:0; padding:2rem 1rem; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
main { max-width: 960px; margin: 0 auto; }
h1 { font-size: 1.6rem; margin: 0 0 .25rem; }
h2 { margin-top: 2rem; border-bottom:1px solid var(--border); padding-bottom:.35rem; }
h3 { margin: 0 0 .4rem; font-size: 1.1rem; }
.muted { color: var(--muted); }
.cards { display:grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap:.6rem; margin:1rem 0; }
.card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:.7rem .9rem; }
.card .count { font-size: 1.5rem; font-weight: 700; }
.finding { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:1rem; margin:.8rem 0; }
.badge { display:inline-block; color:#fff; border-radius:999px; padding:.1rem .55rem; font-size:.75rem; font-weight:600; text-transform:uppercase; }
.critical { background:var(--critical); } .high { background:var(--high); } .medium { background:var(--medium); } .low { background:var(--low); } .info { background:var(--info); }
table { width:100%; border-collapse: collapse; margin:.5rem 0; }
th, td { text-align:left; border-bottom:1px solid var(--border); padding:.35rem .4rem; vertical-align: top; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
pre { white-space: pre-wrap; word-break: break-word; background:var(--bg); border:1px solid var(--border); border-radius:6px; padding:.6rem; overflow:auto; max-height: 22rem; }
details { margin-top:.5rem; }
summary { cursor: pointer; color: var(--muted); }
ul.urls { margin:.3rem 0; padding-left: 1.2rem; }
"#;

fn escape_html(value: &str) -> String {
    let mut content = UntrustedContent::new("html-report", "text", value);
    content.sanitize_control_chars();
    let redacted = redact_sensitive(&content.body);
    let mut escaped = String::with_capacity(redacted.len());
    for ch in redacted.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn severity_class(finding: &Finding) -> &'static str {
    finding.severity.as_str()
}

fn evidence_html(evidence: &Evidence) -> String {
    match evidence {
        Evidence::Http {
            request,
            response,
            redacted,
        } => format!(
            "<p class=\"muted\">HTTP exchange (pre-redacted: {})</p><pre>{}</pre><pre>{}</pre>",
            *redacted,
            escape_html(request),
            escape_html(response)
        ),
        Evidence::Tls { summary } => {
            format!(
                "<p class=\"muted\">TLS</p><pre>{}</pre>",
                escape_html(summary)
            )
        }
        Evidence::Dom { selector, snippet } => format!(
            "<p class=\"muted\">DOM <code>{}</code></p><pre>{}</pre>",
            escape_html(selector),
            escape_html(snippet)
        ),
        Evidence::Screenshot { path } => {
            format!("<p class=\"muted\">Screenshot: {}</p>", escape_html(path))
        }
        Evidence::Scanner { tool, raw_id } => format!(
            "<p class=\"muted\">Scanner {} ({})</p>",
            escape_html(tool),
            escape_html(raw_id)
        ),
    }
}

/// Render a self-contained HTML report.
#[must_use]
pub fn render_html(session: &SessionStore, findings: &[&Finding]) -> String {
    let mut out = String::new();
    out.push_str("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(
        out,
        "<title>Sentinel Report - {}</title>",
        escape_html(session.session_id())
    );
    let _ = writeln!(out, "<style>{STYLE}</style>\n</head>\n<body>\n<main>");
    out.push_str("<h1>Sentinel Security Assessment Report</h1>");
    let _ = writeln!(
        out,
        "<p class=\"muted\">Session <code>{}</code> &middot; generated {}</p>",
        escape_html(session.session_id()),
        chrono::Utc::now().to_rfc3339()
    );
    out.push_str("<h2>Executive summary</h2>");
    out.push_str(&render_summary(findings));
    out.push_str("<h2>Scope</h2>");
    out.push_str(&render_scope(session));
    out.push_str("<h2>Findings</h2>");
    if findings.is_empty() {
        out.push_str("<p class=\"muted\">No findings.</p>");
    }
    for finding in findings {
        out.push_str(&render_finding(finding));
    }
    out.push_str("</main>\n</body>\n</html>\n");
    out
}

fn render_summary(findings: &[&Finding]) -> String {
    let mut out = String::from("<div class=\"cards\">");
    for severity in [
        sentinel_core::Severity::Critical,
        sentinel_core::Severity::High,
        sentinel_core::Severity::Medium,
        sentinel_core::Severity::Low,
        sentinel_core::Severity::Info,
    ] {
        let count = findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count();
        let _ = writeln!(
            out,
            "<div class=\"card\"><span class=\"badge {}\">{}</span><div class=\"count\">{count}</div></div>",
            severity.as_str(),
            severity.as_str()
        );
    }
    let _ = writeln!(
        out,
        "</div><p class=\"muted\">Total findings: {}</p>",
        findings.len()
    );
    out
}

fn render_scope(session: &SessionStore) -> String {
    let Some(scope) = session.scope() else {
        return "<p class=\"muted\">No scope recorded.</p>".to_owned();
    };
    let mut out = String::from("<table><tbody>");
    let hosts = scope
        .allowed_hosts
        .iter()
        .map(|host| escape_html(host.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "<tr><th>Allowed hosts</th><td>{hosts}</td></tr>");
    let _ = writeln!(
        out,
        "<tr><th>Rate limit</th><td>{} req/s</td></tr>",
        scope.rate_limit_rps
    );
    let _ = writeln!(
        out,
        "<tr><th>Request budget</th><td>{}</td></tr>",
        scope.request_budget
    );
    let _ = writeln!(
        out,
        "<tr><th>Authorization</th><td>{} ({:?})</td></tr>",
        escape_html(&scope.attestation.declared_by),
        scope.attestation.basis
    );
    out.push_str("</tbody></table>");
    out
}

fn render_finding(finding: &Finding) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "<article class=\"finding\"><h3>{}: {}</h3>",
        escape_html(&finding.id),
        escape_html(&finding.title)
    );
    let _ = writeln!(
        out,
        "<span class=\"badge {}\">{}</span> <span class=\"muted\">{:?} confidence &middot; {:?} status</span>",
        severity_class(finding),
        finding.severity.as_str(),
        finding.confidence,
        finding.status
    );
    let _ = writeln!(
        out,
        "<p><strong>Category:</strong> {}</p>",
        escape_html(&finding.category)
    );
    if !finding.affected.is_empty() {
        out.push_str("<p><strong>Affected:</strong></p><ul class=\"urls\">");
        for url in &finding.affected {
            let _ = writeln!(out, "<li>{}</li>", escape_html(url.as_str()));
        }
        out.push_str("</ul>");
    }
    let _ = writeln!(
        out,
        "<p><strong>Description:</strong> {}</p>",
        escape_html(&finding.description)
    );
    let _ = writeln!(
        out,
        "<p><strong>Impact:</strong> {}</p>",
        escape_html(&finding.impact)
    );
    let _ = writeln!(
        out,
        "<p><strong>Remediation:</strong> {}</p>",
        escape_html(&finding.remediation)
    );
    if !finding.evidence.is_empty() {
        out.push_str("<details><summary>Evidence</summary>");
        for evidence in &finding.evidence {
            out.push_str(&evidence_html(evidence));
        }
        out.push_str("</details>");
    }
    out.push_str("</article>");
    out
}
