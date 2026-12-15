//! Domain-model contract tests: PDR 7.3 field names, scope validation, and
//! untrusted-content sanitization.

use chrono::{TimeZone, Utc};
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, Confidence, Evidence, Finding, FindingStatus,
    HostPattern, ScopePolicy, SentinelError, Severity, UntrustedContent,
};
use url::Url;

fn sample_finding() -> Finding {
    Finding {
        id: "F-0001".to_owned(),
        title: "Missing Content-Security-Policy".to_owned(),
        category: "A05:2021 - Security Misconfiguration".to_owned(),
        cwe: Some("CWE-693".to_owned()),
        severity: Severity::Medium,
        confidence: Confidence::High,
        affected: vec![Url::parse("https://example.com/login").unwrap()],
        evidence: vec![Evidence::Http {
            request: "GET /login HTTP/1.1".to_owned(),
            response: "HTTP/1.1 200 OK (redacted)".to_owned(),
            redacted: true,
        }],
        description: "The response has no Content-Security-Policy header.".to_owned(),
        impact: "Increases the impact of injection bugs.".to_owned(),
        remediation: "Send a restrictive Content-Security-Policy.".to_owned(),
        references: vec!["https://owasp.org/www-project-secure-headers/".to_owned()],
        status: FindingStatus::Draft,
        created_at: Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap(),
        updated_at: Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap(),
        fingerprint: "sha256:abc123".to_owned(),
    }
}

fn sample_policy() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("example.com").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: vec!["/admin".to_owned()],
        rate_limit_rps: 2.0,
        max_concurrency: 4,
        request_budget: 500,
        allow_destructive_methods: false,
        allow_loopback_for_local_benchmark: false,
        attestation: AuthorizationAttestation {
            declared_by: "tester".to_owned(),
            basis: AuthorizationBasis::Owner,
            reference: None,
            attested_at: Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap(),
        },
    }
}

#[test]
fn finding_json_round_trip_uses_pdr_field_names() {
    let finding = sample_finding();
    let json = serde_json::to_value(&finding).unwrap();
    for field in [
        "id",
        "title",
        "category",
        "cwe",
        "severity",
        "confidence",
        "affected",
        "evidence",
        "description",
        "impact",
        "remediation",
        "references",
        "status",
        "created_at",
        "updated_at",
        "fingerprint",
    ] {
        assert!(json.get(field).is_some(), "missing PDR field {field}");
    }
    assert_eq!(json["severity"], "medium");
    assert_eq!(json["confidence"], "high");
    assert_eq!(json["status"], "draft");
    assert_eq!(json["evidence"][0]["type"], "http");

    let parsed: Finding = serde_json::from_value(json).unwrap();
    assert_eq!(parsed, finding);
}

#[test]
fn scope_validate_rejects_empty_hosts() {
    let mut policy = sample_policy();
    policy.allowed_hosts.clear();
    let error = policy.validate().unwrap_err();
    assert!(matches!(error, SentinelError::InvalidInput { .. }));
}

#[test]
fn scope_validate_rejects_blank_attestation() {
    let mut policy = sample_policy();
    policy.attestation.declared_by = "   ".to_owned();
    assert!(policy.validate().is_err());
}

#[test]
fn scope_validate_rejects_non_positive_rate_limit() {
    let mut policy = sample_policy();
    policy.rate_limit_rps = 0.0;
    assert!(policy.validate().is_err());
    policy.rate_limit_rps = f64::NAN;
    assert!(policy.validate().is_err());
}

#[test]
fn scope_validate_accepts_complete_policy() {
    assert!(sample_policy().validate().is_ok());
}

#[test]
fn host_patterns_match_exact_and_wildcard() {
    let exact = HostPattern::new("Example.COM").unwrap();
    assert!(exact.matches("example.com"));
    assert!(!exact.matches("api.example.com"));

    let wildcard = HostPattern::new("*.example.com").unwrap();
    assert!(wildcard.matches("api.example.com"));
    assert!(!wildcard.matches("example.com"));
    assert!(!wildcard.matches("evil-example.com"));

    assert!(HostPattern::new("https://example.com").is_err());
    assert!(HostPattern::new("").is_err());
}

#[test]
fn untrusted_content_strips_ansi_and_null_bytes() {
    let mut content =
        UntrustedContent::new("https://example.com", "text/html", "safe\u{0}\u{1b}[2Jtail");
    content.sanitize_control_chars();
    assert_eq!(content.body, "safetail");
    assert!(content.untrusted);
}
