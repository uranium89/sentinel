//! `report_generate`: Markdown/JSON reports with mandatory redaction.
//!
//! Every target-derived string is sanitized and escaped before it reaches a
//! report, and all evidence passes through [`redact_sensitive`] (INV-4/5).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use schemars::JsonSchema;
use sentinel_core::{Evidence, Finding, FindingStatus, SentinelError, UntrustedContent};
use sentinel_store::{diff_findings, FindingDelta, SessionStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::redact::{redact_json, redact_sensitive};

/// Report schema version for JSON output.
pub const SCHEMA_VERSION: &str = "1.0";

/// Output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    /// Human-readable Markdown.
    Markdown,
    /// Machine-readable versioned JSON.
    Json,
    /// Standalone HTML.
    Html,
    /// SARIF 2.1.0 for code scanning.
    Sarif,
}

/// Input for the `report_generate` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct ReportParams {
    /// Output format.
    pub format: ReportFormat,
    /// Only include findings with these statuses (default: all).
    pub include_statuses: Option<Vec<String>>,
    /// Compare against this baseline session (same data directory).
    pub baseline_session_id: Option<String>,
    /// Optional file path (inside the session directory or workspace).
    pub output_path: Option<String>,
}

/// Generated report.
#[derive(Debug, Clone, Serialize)]
pub struct ReportOutput {
    /// Format used.
    pub format: ReportFormat,
    /// Rendered report text.
    pub content: String,
    /// Path written, when `output_path` was supplied.
    pub path: Option<String>,
}

/// Render a report from the stored session findings.
///
/// # Errors
///
/// Returns [`SentinelError::InvalidInput`] for unknown statuses or unsafe
/// output paths, and [`SentinelError::Internal`] on serialization or I/O
/// failure.
pub fn generate_report(
    session: &SessionStore,
    params: &ReportParams,
) -> Result<ReportOutput, SentinelError> {
    let statuses = parse_statuses(params.include_statuses.as_deref())?;
    let findings: Vec<&Finding> = session
        .findings()
        .iter()
        .filter(|finding| match &statuses {
            None => true,
            Some(wanted) => wanted.contains(&finding.status),
        })
        .collect();

    let delta = match &params.baseline_session_id {
        Some(baseline_id) => {
            let data_dir = session
                .root()
                .parent()
                .ok_or_else(|| SentinelError::Internal {
                    message: "session directory has no parent data directory".to_owned(),
                })?;
            let baseline = SessionStore::load_existing(data_dir, baseline_id)?;
            Some(diff_findings(baseline.findings(), session.findings()))
        }
        None => None,
    };

    let content = render(params.format, session, &findings, delta.as_ref())?;

    let path = match &params.output_path {
        Some(requested) => {
            let path = resolve_output_path(session, requested)?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|error| SentinelError::Internal {
                    message: format!("failed to create report directory: {error}"),
                })?;
            }
            std::fs::write(&path, content.as_bytes()).map_err(|error| SentinelError::Internal {
                message: format!("failed to write report: {error}"),
            })?;
            Some(path.display().to_string())
        }
        None => None,
    };

    Ok(ReportOutput {
        format: params.format,
        content,
        path,
    })
}

fn render(
    format: ReportFormat,
    session: &SessionStore,
    findings: &[&Finding],
    delta: Option<&FindingDelta>,
) -> Result<String, SentinelError> {
    match format {
        ReportFormat::Markdown => Ok(render_markdown(session, findings, delta)),
        ReportFormat::Json => serde_json::to_string_pretty(&render_json(session, findings, delta)?)
            .map_err(|error| SentinelError::Internal {
                message: format!("failed to serialize JSON report: {error}"),
            }),
        ReportFormat::Html => Ok(crate::html_report::render_html(session, findings)),
        ReportFormat::Sarif => {
            crate::sarif::render_sarif_string(findings, env!("CARGO_PKG_VERSION"))
                .map_err(|message| SentinelError::Internal { message })
        }
    }
}

fn parse_statuses(values: Option<&[String]>) -> Result<Option<Vec<FindingStatus>>, SentinelError> {
    values
        .map(|values| {
            values
                .iter()
                .map(|value| match value.to_ascii_lowercase().as_str() {
                    "draft" => Ok(FindingStatus::Draft),
                    "verified" => Ok(FindingStatus::Verified),
                    "false_positive" => Ok(FindingStatus::FalsePositive),
                    "accepted_risk" => Ok(FindingStatus::AcceptedRisk),
                    "fixed" => Ok(FindingStatus::Fixed),
                    other => Err(SentinelError::invalid_input(format!(
                        "unknown finding status {other:?}"
                    ))),
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
}

fn status_name(status: FindingStatus) -> &'static str {
    match status {
        FindingStatus::Draft => "draft",
        FindingStatus::Verified => "verified",
        FindingStatus::FalsePositive => "false_positive",
        FindingStatus::AcceptedRisk => "accepted_risk",
        FindingStatus::Fixed => "fixed",
    }
}

fn severity_counts(findings: &[&Finding]) -> BTreeMap<&'static str, usize> {
    let mut counts: BTreeMap<&'static str, usize> = [
        ("critical", 0),
        ("high", 0),
        ("medium", 0),
        ("low", 0),
        ("info", 0),
    ]
    .into_iter()
    .collect();
    for finding in findings {
        *counts.entry(finding.severity.as_str()).or_insert(0) += 1;
    }
    counts
}

fn render_json(
    session: &SessionStore,
    findings: &[&Finding],
    delta: Option<&FindingDelta>,
) -> Result<Value, SentinelError> {
    let mut finding_values = Vec::with_capacity(findings.len());
    for finding in findings {
        let mut value = serde_json::to_value(finding).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize finding: {error}"),
        })?;
        redact_json(&mut value);
        finding_values.push(value);
    }

    let mut by_status: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_category: BTreeMap<&str, usize> = BTreeMap::new();
    for finding in findings {
        *by_status.entry(status_name(finding.status)).or_insert(0) += 1;
        *by_category.entry(finding.category.as_str()).or_insert(0) += 1;
    }

    let mut report = json!({
        "schema_version": SCHEMA_VERSION,
        "session": {
            "id": session.session_id(),
            "scope": session.scope(),
        },
        "summary": {
            "total": findings.len(),
            "by_severity": severity_counts(findings),
            "by_status": by_status,
            "by_category": by_category,
        },
        "findings": finding_values,
    });
    if let Some(delta) = delta {
        report["delta"] = serde_json::to_value(delta).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize delta: {error}"),
        })?;
    }
    Ok(report)
}

fn render_markdown(
    session: &SessionStore,
    findings: &[&Finding],
    delta: Option<&FindingDelta>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Sentinel Security Assessment Report\n");
    let _ = writeln!(
        out,
        "- **Session:** `{}`",
        escape_inline(session.session_id())
    );
    let _ = writeln!(out, "- **Generated:** {}", Utc::now().to_rfc3339());
    let _ = writeln!(out, "- **Findings:** {}\n", findings.len());

    out.push_str("## Executive Summary\n\n| Severity | Count |\n|---|---|\n");
    for (severity, count) in severity_counts(findings) {
        let _ = writeln!(out, "| {severity} | {count} |");
    }

    if let Some(delta) = delta {
        render_delta(&mut out, delta);
    }

    out.push_str("\n## Scope\n\n");
    match session.scope() {
        Some(scope) => {
            let hosts: Vec<String> = scope
                .allowed_hosts
                .iter()
                .map(|host| escape_inline(host.as_str()))
                .collect();
            let _ = writeln!(out, "- **Allowed hosts:** {}", hosts.join(", "));
            if !scope.allowed_paths.is_empty() {
                let _ = writeln!(
                    out,
                    "- **Allowed paths:** {}",
                    scope.allowed_paths.join(", ")
                );
            }
            if !scope.excluded_paths.is_empty() {
                let _ = writeln!(
                    out,
                    "- **Excluded paths:** {}",
                    scope.excluded_paths.join(", ")
                );
            }
            let _ = writeln!(out, "- **Rate limit:** {} req/s", scope.rate_limit_rps);
            let _ = writeln!(out, "- **Request budget:** {}", scope.request_budget);
            let _ = writeln!(
                out,
                "- **Authorization:** {} ({:?})",
                escape_inline(&scope.attestation.declared_by),
                scope.attestation.basis
            );
            if let Some(reference) = &scope.attestation.reference {
                let _ = writeln!(
                    out,
                    "- **Authorization reference:** {}",
                    escape_inline(reference)
                );
            }
        }
        None => out.push_str("No scope recorded for this session.\n"),
    }

    out.push_str("\n## OWASP / CWE Breakdown\n\n| Category | CWE | Count |\n|---|---|---|\n");
    let mut breakdown: BTreeMap<(String, String), usize> = BTreeMap::new();
    for finding in findings {
        let key = (
            finding.category.clone(),
            finding.cwe.clone().unwrap_or_default(),
        );
        *breakdown.entry(key).or_insert(0) += 1;
    }
    for ((category, cwe), count) in breakdown {
        let _ = writeln!(
            out,
            "| {} | {} | {count} |",
            escape_inline(&category),
            escape_inline(&cwe)
        );
    }

    out.push_str("\n## Findings\n");
    if findings.is_empty() {
        out.push_str("\nNo findings matched the requested filters.\n");
    }
    for finding in findings {
        render_finding(&mut out, finding);
    }
    out
}

fn render_delta(out: &mut String, delta: &FindingDelta) {
    let (new, fixed, persisting) = delta.counts();
    out.push_str("\n## Delta Summary\n\n");
    out.push_str("| Group | Count |\n|---|---|\n");
    let _ = writeln!(out, "| New regressions | {new} |");
    let _ = writeln!(out, "| Fixed | {fixed} |");
    let _ = writeln!(out, "| Persisting | {persisting} |");
    for (label, items) in [
        ("New regression", &delta.new_regressions),
        ("Fixed", &delta.fixed),
        ("Persisting", &delta.persisting),
    ] {
        for item in items {
            let _ = writeln!(
                out,
                "- **{label}:** {} {}",
                escape_inline(&item.id),
                escape_inline(&item.title)
            );
        }
    }
}

fn render_finding(out: &mut String, finding: &Finding) {
    let _ = write!(
        out,
        "\n### {}: {}\n\n",
        escape_inline(&finding.id),
        escape_inline(&finding.title)
    );
    let _ = writeln!(
        out,
        "- **Severity:** {} ({:?} confidence)",
        finding.severity.as_str(),
        finding.confidence
    );
    let _ = writeln!(out, "- **Status:** {}", status_name(finding.status));
    let _ = writeln!(out, "- **Category:** {}", escape_inline(&finding.category));
    if let Some(cwe) = &finding.cwe {
        let _ = writeln!(out, "- **CWE:** {}", escape_inline(cwe));
    }
    let _ = writeln!(
        out,
        "- **Fingerprint:** `{}`",
        escape_inline(&finding.fingerprint)
    );
    out.push_str("- **Affected:**\n");
    for url in &finding.affected {
        let _ = writeln!(out, "  - {}", escape_inline(url.as_str()));
    }
    let _ = writeln!(
        out,
        "\n**Description:** {}",
        escape_inline(&finding.description)
    );
    let _ = writeln!(out, "\n**Impact:** {}", escape_inline(&finding.impact));
    let _ = writeln!(
        out,
        "\n**Remediation:** {}",
        escape_inline(&finding.remediation)
    );
    if !finding.references.is_empty() {
        out.push_str("\n**References:**\n");
        for reference in &finding.references {
            let _ = writeln!(out, "- {}", escape_inline(reference));
        }
    }
    if !finding.evidence.is_empty() {
        out.push_str("\n**Evidence:**\n");
        for evidence in &finding.evidence {
            render_evidence(out, evidence);
        }
    }
}

fn render_evidence(out: &mut String, evidence: &Evidence) {
    match evidence {
        Evidence::Http {
            request,
            response,
            redacted,
        } => {
            let _ = writeln!(out, "\n_HTTP exchange (pre-redacted: {redacted})_\n");
            out.push_str(&fenced(request));
            out.push_str(&fenced(response));
        }
        Evidence::Tls { summary } => {
            out.push_str("\n_TLS certificate_\n\n");
            out.push_str(&fenced(summary));
        }
        Evidence::Dom { selector, snippet } => {
            let _ = writeln!(out, "\n_DOM `{}`_\n", escape_inline(selector));
            out.push_str(&fenced(snippet));
        }
        Evidence::Screenshot { path } => {
            let _ = writeln!(out, "\n_Screenshot:_ {}", escape_inline(path));
        }
        Evidence::Scanner { tool, raw_id } => {
            let _ = writeln!(
                out,
                "\n_Scanner_ {} ({})",
                escape_inline(tool),
                escape_inline(raw_id)
            );
        }
    }
}

/// Escape untrusted text for inline Markdown: no raw HTML, no link/image
/// syntax, no emphasis or heading markers, no line breaks.
fn escape_inline(value: &str) -> String {
    let mut content = UntrustedContent::new("report", "inline", value);
    content.sanitize_control_chars();
    let mut escaped = String::with_capacity(content.body.len());
    for ch in content.body.chars() {
        match ch {
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '<' | '>' | '#' | '|' | '~' | '!'
            | '&' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            '\n' | '\r' => escaped.push(' '),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Sanitize, redact, and fence untrusted content for a Markdown code block.
fn fenced(value: &str) -> String {
    let mut content = UntrustedContent::new("report", "evidence", value);
    content.sanitize_control_chars();
    let body = redact_sensitive(&content.body);
    let longest_run = longest_backtick_run(&body);
    let fence = "`".repeat((longest_run + 1).max(3));
    format!("{fence}\n{body}\n{fence}\n")
}

fn longest_backtick_run(value: &str) -> usize {
    let mut longest = 0;
    let mut current = 0;
    for ch in value.chars() {
        if ch == '`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    longest
}

fn resolve_output_path(session: &SessionStore, requested: &str) -> Result<PathBuf, SentinelError> {
    if requested.trim().is_empty() {
        return Err(SentinelError::invalid_input(
            "output path must not be empty",
        ));
    }
    let session_root = normalize(session.root());
    let requested_path = Path::new(requested);
    let candidate = if requested_path.is_absolute() {
        requested_path.to_path_buf()
    } else {
        session_root.join(requested_path)
    };
    let normalized = normalize(&candidate);
    let workspace = std::env::current_dir()
        .map(|dir| normalize(&dir))
        .unwrap_or_default();
    if normalized.starts_with(&session_root) || normalized.starts_with(&workspace) {
        Ok(normalized)
    } else {
        Err(SentinelError::invalid_input(format!(
            "output path must be inside the session directory or workspace: {}",
            normalized.display()
        )))
    }
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}
