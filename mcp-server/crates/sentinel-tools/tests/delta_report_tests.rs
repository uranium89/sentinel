//! Delta reporting across two sessions.

use chrono::Utc;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy, SentinelError, Severity,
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
            declared_by: "delta-tester".to_owned(),
            basis: AuthorizationBasis::Owner,
            reference: None,
            attested_at: Utc::now(),
        },
    }
}

fn add(store: &mut SessionStore, title: &str, path: &str) {
    let mut input = NewFinding::new(
        title,
        "A05:2021 - Security Misconfiguration",
        Severity::Medium,
    );
    input.affected = vec![Url::parse(&format!("https://example.com{path}")).unwrap()];
    store.create_finding(input).unwrap();
}

fn params(format: ReportFormat, baseline: Option<&str>) -> ReportParams {
    ReportParams {
        format,
        include_statuses: None,
        baseline_session_id: baseline.map(ToOwned::to_owned),
        output_path: None,
    }
}

#[test]
fn delta_report_groups_new_fixed_and_persisting_findings() {
    let dir = TempDir::new().unwrap();
    let mut baseline = SessionStore::create(dir.path(), "baseline", policy()).unwrap();
    add(&mut baseline, "Shared finding", "/shared");
    add(&mut baseline, "Only baseline", "/old");
    let mut current = SessionStore::create(dir.path(), "current", policy()).unwrap();
    add(&mut current, "Shared finding", "/shared");
    add(&mut current, "New issue", "/new");

    let markdown = generate_report(&current, &params(ReportFormat::Markdown, Some("baseline")))
        .unwrap()
        .content;
    assert!(markdown.contains("## Delta Summary"));
    assert!(markdown.contains("| New regressions | 1 |"));
    assert!(markdown.contains("| Fixed | 1 |"));
    assert!(markdown.contains("| Persisting | 1 |"));
    assert!(markdown.contains("**New regression:**"));
    assert!(markdown.contains("New issue"));

    let json = generate_report(&current, &params(ReportFormat::Json, Some("baseline")))
        .unwrap()
        .content;
    let value: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        value["delta"]["new_regressions"].as_array().unwrap().len(),
        1
    );
    assert_eq!(value["delta"]["fixed"].as_array().unwrap().len(), 1);
    assert_eq!(value["delta"]["persisting"].as_array().unwrap().len(), 1);
    assert_eq!(value["delta"]["fixed"][0]["title"], "Only baseline");
}

#[test]
fn malformed_or_missing_baseline_is_rejected() {
    let dir = TempDir::new().unwrap();
    let current = SessionStore::create(dir.path(), "current", policy()).unwrap();

    let error =
        generate_report(&current, &params(ReportFormat::Json, Some("../evil"))).unwrap_err();
    assert!(matches!(error, SentinelError::InvalidInput { .. }));

    let error = generate_report(
        &current,
        &params(ReportFormat::Json, Some("does-not-exist")),
    )
    .unwrap_err();
    assert!(matches!(error, SentinelError::NotFound { .. }));
}

#[test]
fn no_delta_section_without_baseline() {
    let dir = TempDir::new().unwrap();
    let mut current = SessionStore::create(dir.path(), "current", policy()).unwrap();
    add(&mut current, "Something", "/x");
    let markdown = generate_report(&current, &params(ReportFormat::Markdown, None))
        .unwrap()
        .content;
    assert!(!markdown.contains("## Delta Summary"));
    let json = generate_report(&current, &params(ReportFormat::Json, None))
        .unwrap()
        .content;
    let value: Value = serde_json::from_str(&json).unwrap();
    assert!(value.get("delta").is_none());
}
