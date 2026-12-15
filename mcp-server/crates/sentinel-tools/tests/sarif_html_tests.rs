//! HTML escaping/CSP and SARIF 2.1.0 schema validation tests.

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
            declared_by: "export-tester".to_owned(),
            basis: AuthorizationBasis::Owner,
            reference: None,
            attested_at: Utc::now(),
        },
    }
}

fn session(dir: &TempDir) -> SessionStore {
    let mut store = SessionStore::create(dir.path(), "export-session", policy()).unwrap();

    let mut high = NewFinding::new(
        "<script>alert(1)</script>",
        "A03:2021 - Injection",
        Severity::High,
    );
    high.cwe = Some("CWE-79".to_owned());
    high.affected = vec![Url::parse("https://example.com/login").unwrap()];
    high.evidence = vec![Evidence::Http {
        request: "GET /login HTTP/1.1\nAuthorization: Bearer supersecret123".to_owned(),
        response: "HTTP/1.1 200 OK\n\n\"><img src=x onerror=alert(1)>".to_owned(),
        redacted: false,
    }];
    high.description = String::from("Reflected <b>input</b>");
    high.impact = String::from("Script execution");
    high.remediation = String::from("Encode output");
    store.create_finding(high).unwrap();

    let mut low = NewFinding::new(
        "Missing HSTS",
        "A02:2021 - Cryptographic Failures",
        Severity::Low,
    );
    low.affected = vec![Url::parse("https://example.com/").unwrap()];
    store.create_finding(low).unwrap();
    store
}

fn params(format: ReportFormat) -> ReportParams {
    ReportParams {
        format,
        include_statuses: None,
        baseline_session_id: None,
        output_path: None,
    }
}

#[test]
fn html_escapes_untrusted_content_and_loads_no_external_assets() {
    let dir = TempDir::new().unwrap();
    let store = session(&dir);
    let html = generate_report(&store, &params(ReportFormat::Html))
        .unwrap()
        .content;

    assert!(html.starts_with("<!doctype html>"));
    assert!(html.contains("Content-Security-Policy"));
    assert!(html.contains("default-src 'none'"));
    // No raw injected markup or tags of our own.
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(!html.contains("<img src=x"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("<link"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    // No external assets.
    assert!(!html.contains("src=\"http"));
    assert!(!html.contains("href=\"http"));
    assert!(!html.contains("@import"));
    assert!(!html.contains("url(http"));
    // Secrets are redacted.
    assert!(!html.contains("supersecret123"));
    assert!(html.contains("[REDACTED]"));
    // Severity badges for both findings.
    assert!(html.contains("class=\"badge high\""));
    assert!(html.contains("class=\"badge low\""));
}

#[test]
fn sarif_is_valid_and_maps_severity_levels() {
    let dir = TempDir::new().unwrap();
    let store = session(&dir);
    let content = generate_report(&store, &params(ReportFormat::Sarif))
        .unwrap()
        .content;
    let sarif: Value = serde_json::from_str(&content).unwrap();

    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "sentinel");
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().any(|rule| rule["id"] == "CWE-79"));

    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    let high = results
        .iter()
        .find(|result| result["properties"]["severity"] == "high")
        .unwrap();
    assert_eq!(high["level"], "error");
    assert_eq!(high["ruleId"], "CWE-79");
    assert!(high["fingerprints"]["sentinel/v1"].is_string());
    let low = results
        .iter()
        .find(|result| result["properties"]["severity"] == "low")
        .unwrap();
    assert_eq!(low["level"], "note");

    // Official SARIF 2.1.0 schema validation.
    let schema: Value =
        serde_json::from_str(include_str!("fixtures/sarif-2.1.0-schema.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    validator.validate(&sarif).unwrap();

    assert!(!content.contains("supersecret123"));
}

#[test]
fn all_four_formats_render() {
    let dir = TempDir::new().unwrap();
    let store = session(&dir);
    let markdown = generate_report(&store, &params(ReportFormat::Markdown))
        .unwrap()
        .content;
    assert!(markdown.starts_with("# Sentinel Security Assessment Report"));
    let json = generate_report(&store, &params(ReportFormat::Json))
        .unwrap()
        .content;
    let value: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["schema_version"], "1.0");
    let html = generate_report(&store, &params(ReportFormat::Html))
        .unwrap()
        .content;
    assert!(html.contains("<!doctype html>"));
    let sarif = generate_report(&store, &params(ReportFormat::Sarif))
        .unwrap()
        .content;
    assert!(sarif.contains("\"version\": \"2.1.0\""));
}
