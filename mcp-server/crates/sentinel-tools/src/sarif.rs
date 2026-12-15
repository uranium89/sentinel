//! SARIF 2.1.0 export for GitHub Code Scanning / CI ingestion.
//!
//! Every target-derived string is redacted and sanitized before it enters the
//! document (INV-4/5).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use sentinel_core::{Finding, FindingStatus, Severity, UntrustedContent};
use serde_json::{json, Value};

use crate::redact::redact_sensitive;

/// SARIF version emitted.
pub const SARIF_VERSION: &str = "2.1.0";
/// Canonical SARIF schema URL.
pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

fn sanitized(value: &str) -> String {
    let mut content = UntrustedContent::new("sarif", "text", value);
    content.sanitize_control_chars();
    redact_sensitive(&content.body)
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

/// SARIF level for a severity.
#[must_use]
pub fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn rule_id(finding: &Finding) -> String {
    if let Some(cwe) = &finding.cwe {
        return sanitized(cwe);
    }
    if !finding.category.is_empty() {
        return sanitized(&finding.category);
    }
    "sentinel/finding".to_owned()
}

fn tags(finding: &Finding) -> Vec<String> {
    let mut tags = vec!["security".to_owned(), "sentinel".to_owned()];
    if let Some(cwe) = &finding.cwe {
        tags.push(sanitized(cwe));
    }
    if !finding.category.is_empty() {
        tags.push(sanitized(&finding.category));
    }
    tags
}

/// Build a SARIF 2.1.0 document.
#[must_use]
pub fn render_sarif(findings: &[&Finding], tool_version: &str) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(findings.len());

    for finding in findings {
        let rule_id = rule_id(finding);
        rules.entry(rule_id.clone()).or_insert_with(|| {
            let mut rule = json!({
                "id": rule_id,
                "name": sanitized(&finding.title),
                "shortDescription": { "text": sanitized(&finding.description) },
                "fullDescription": { "text": sanitized(&finding.impact) },
                "help": {
                    "text": sanitized(&finding.remediation),
                    "markdown": sanitized(&finding.remediation),
                },
                "properties": { "tags": tags(finding) },
            });
            if let Some(reference) = finding.references.first() {
                rule["helpUri"] = json!(sanitized(reference));
            }
            rule
        });

        let uri = finding
            .affected
            .first()
            .map_or_else(|| "sentinel://session".to_owned(), ToString::to_string);
        let message = format!("{}: {}", finding.title, finding.description);
        results.push(json!({
            "ruleId": rule_id,
            "level": level(finding.severity),
            "message": { "text": sanitized(&message) },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": sanitized(&uri) },
                }
            }],
            "fingerprints": { "sentinel/v1": finding.fingerprint },
            "properties": {
                "severity": finding.severity.as_str(),
                "status": status_name(finding.status),
                "confidence": format!("{:?}", finding.confidence).to_ascii_lowercase(),
                "cwe": finding.cwe.clone().map(|cwe| sanitized(&cwe)),
                "owasp": sanitized(&finding.category),
            }
        }));
    }

    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "sentinel",
                    "informationUri": "https://github.com/uranium89/sentinel",
                    "version": tool_version,
                    "semanticVersion": tool_version,
                    "rules": rules.into_values().collect::<Vec<_>>(),
                }
            },
            "results": results,
            "columnKind": "utf16CodeUnits",
        }]
    })
}

/// Serialize a SARIF document with a stable trailing newline.
///
/// # Errors
///
/// Returns an error only if the document cannot be serialized.
pub fn render_sarif_string(findings: &[&Finding], tool_version: &str) -> Result<String, String> {
    let mut output =
        serde_json::to_string_pretty(&render_sarif(findings, tool_version)).map_err(|error| {
            let mut message = String::new();
            let _ = write!(message, "failed to serialize SARIF: {error}");
            message
        })?;
    output.push('\n');
    Ok(output)
}
