//! Report rendering and redaction tests.

use chrono::Utc;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, Evidence, HostPattern, ScopePolicy, Severity,
};
use sentinel_store::{NewFinding, SessionStore};
use sentinel_tools::report_generate::{generate_report, ReportFormat, ReportParams};
use serde_json::Value;
use tempfile::TempDir;
use url::Url;

fn policy() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("example.com").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: Vec::new(),
        rate_limit_rps: 5.0,
        max_concurrency: 4,
        request_budget: 500,
        allow_destructive_methods: false,
        allow_loopback_for_local_benchmark: false,
        attestation: AuthorizationAttestation {
            declared_by: "report-tester".to_owned(),
            basis: AuthorizationBasis::WrittenPermission,
            reference: Some("TICKET-42".to_owned()),
            attested_at: Utc::now(),
        },
    }
}

fn sample_session(dir: &TempDir) -> SessionStore {
    let mut store = SessionStore::create(dir.path(), "report-session", policy()).unwrap();

    let mut high = NewFinding::new(
        "# Injected\n<script>alert(1)</script>",
        "A03:2021 - Injection",
        Severity::High,
    );
    high.affected = vec![Url::parse("https://example.com/login").unwrap()];
    high.evidence = vec![Evidence::Http {
        request: "GET /login HTTP/1.1\nAuthorization: Bearer supersecrettoken123456".to_owned(),
        response: "HTTP/1.1 200 OK\nSet-Cookie: session=abcdef123456; HttpOnly".to_owned(),
        redacted: false,
    }];
    high.description = String::from("Reflected input in the login form.");
    high.impact = String::from("Script execution in the victim's browser.");
    high.remediation = String::from("Encode output and add a CSP.");
    high.references = vec!["https://owasp.org/xss".to_owned()];
    store.create_finding(high).unwrap();

    let mut medium = NewFinding::new(
        "Missing HSTS",
        "A02:2021 - Cryptographic Failures",
        Severity::Medium,
    );
    medium.affected = vec![Url::parse("https://example.com/").unwrap()];
    medium.description = String::from("No Strict-Transport-Security header.");
    store.create_finding(medium).unwrap();
    store
}

#[test]
fn markdown_report_groups_severities_and_redacts_evidence() {
    let dir = TempDir::new().unwrap();
    let store = sample_session(&dir);
    let output = generate_report(
        &store,
        &ReportParams {
            format: ReportFormat::Markdown,
            include_statuses: None,
            baseline_session_id: None,
            output_path: None,
        },
    )
    .unwrap();
    let markdown = output.content;
    assert!(markdown.starts_with("# Sentinel Security Assessment Report"));
    assert!(markdown.contains("## Executive Summary"));
    assert!(markdown.contains("| high | 1 |"));
    assert!(markdown.contains("| medium | 1 |"));
    assert!(markdown.contains("## Scope"));
    assert!(markdown.contains("example.com"));
    assert!(markdown.contains("## OWASP / CWE Breakdown"));
    assert!(markdown.contains("### F-0001:"));
    assert!(markdown.contains("### F-0002:"));
    assert!(markdown.contains("[REDACTED]"));
    assert!(!markdown.contains("supersecrettoken123456"));
    assert!(!markdown.contains("abcdef123456"));
}

#[test]
fn markdown_escapes_injected_target_content() {
    let dir = TempDir::new().unwrap();
    let store = sample_session(&dir);
    let output = generate_report(
        &store,
        &ReportParams {
            format: ReportFormat::Markdown,
            include_statuses: None,
            baseline_session_id: None,
            output_path: None,
        },
    )
    .unwrap();
    let markdown = output.content;
    // No raw HTML and no injected heading.
    assert!(!markdown.contains("<script>"));
    assert!(!markdown
        .lines()
        .any(|line| line.starts_with("### # Injected")));
    assert!(markdown.contains("\\# Injected"));
    assert!(markdown.contains("\\<script\\>"));
}

#[test]
fn json_report_is_versioned_complete_and_redacted() {
    let dir = TempDir::new().unwrap();
    let store = sample_session(&dir);
    let output = generate_report(
        &store,
        &ReportParams {
            format: ReportFormat::Json,
            include_statuses: None,
            baseline_session_id: None,
            output_path: None,
        },
    )
    .unwrap();
    let value: Value = serde_json::from_str(&output.content).unwrap();
    assert_eq!(value["schema_version"], "1.0");
    assert_eq!(value["session"]["id"], "report-session");
    assert_eq!(value["session"]["scope"]["allowed_hosts"][0], "example.com");
    assert_eq!(value["summary"]["total"], 2);
    assert_eq!(value["summary"]["by_severity"]["high"], 1);
    assert_eq!(value["summary"]["by_severity"]["medium"], 1);
    assert_eq!(value["summary"]["by_status"]["draft"], 2);
    let findings = value["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0]["id"], "F-0001");
    assert!(!output.content.contains("supersecrettoken123456"));
    assert!(!output.content.contains("abcdef123456"));
}

#[test]
fn include_statuses_filters_findings() {
    let dir = TempDir::new().unwrap();
    let store = sample_session(&dir);
    let output = generate_report(
        &store,
        &ReportParams {
            format: ReportFormat::Json,
            include_statuses: Some(vec!["verified".to_owned()]),
            baseline_session_id: None,
            output_path: None,
        },
    )
    .unwrap();
    let value: Value = serde_json::from_str(&output.content).unwrap();
    assert_eq!(value["summary"]["total"], 0);
    assert_eq!(value["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn output_path_is_confined_to_session_or_workspace() {
    let dir = TempDir::new().unwrap();
    let store = sample_session(&dir);
    let params = |path: &str| ReportParams {
        format: ReportFormat::Markdown,
        include_statuses: None,
        baseline_session_id: None,
        output_path: Some(path.to_owned()),
    };
    assert!(generate_report(&store, &params("../../escape.md")).is_err());
    assert!(generate_report(&store, &params("/etc/sentinel-escape.md")).is_err());

    let output = generate_report(&store, &params("reports/report.md")).unwrap();
    let written = output.path.unwrap();
    let content = std::fs::read_to_string(&written).unwrap();
    assert!(content.contains("# Sentinel Security Assessment Report"));
    assert!(written.starts_with(dir.path().join("report-session").to_str().unwrap()));
}
