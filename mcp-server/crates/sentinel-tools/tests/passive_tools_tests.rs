//! Passive tool tests: header review, cookie review, fingerprinting, and TLS
//! scope enforcement.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy, SentinelError,
};
use sentinel_scope::{ScopeGuard, ScopedHttpClient};
use sentinel_tools::analyze_cookies::analyze_set_cookies;
use sentinel_tools::analyze_headers::{analyze_header_map, CheckStatus};
use sentinel_tools::fingerprint_tech::{detect, load_signatures, DEFAULT_SIGNATURES};
use sentinel_tools::tls_inspect::tls_inspect;

fn policy(host: &str) -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new(host).unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: Vec::new(),
        rate_limit_rps: 1000.0,
        max_concurrency: 2,
        request_budget: 100,
        allow_destructive_methods: false,
        allow_loopback_for_local_benchmark: false,
        attestation: AuthorizationAttestation {
            declared_by: "tester".to_owned(),
            basis: AuthorizationBasis::Owner,
            reference: None,
            attested_at: Utc::now(),
        },
    }
}

#[test]
fn header_analysis_flags_weak_csp_and_credentialed_wildcard_cors() {
    let headers = BTreeMap::from([
        (
            "content-security-policy".to_owned(),
            "default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval'".to_owned(),
        ),
        ("access-control-allow-origin".to_owned(), "*".to_owned()),
        (
            "access-control-allow-credentials".to_owned(),
            "true".to_owned(),
        ),
    ]);
    let analysis = analyze_header_map(&headers, None);
    let check = |name: &str| {
        analysis
            .checks
            .iter()
            .find(|check| check.header == name)
            .unwrap()
    };
    assert_eq!(check("content-security-policy").status, CheckStatus::Warn);
    assert!(check("content-security-policy")
        .detail
        .contains("unsafe-inline"));
    assert_eq!(
        check("access-control-allow-origin").status,
        CheckStatus::Fail
    );
    assert_eq!(
        check("access-control-allow-origin").cwe.as_deref(),
        Some("CWE-942")
    );
    assert_eq!(check("strict-transport-security").status, CheckStatus::Warn);
    assert_eq!(check("x-frame-options").status, CheckStatus::Warn);
    assert_eq!(check("x-content-type-options").status, CheckStatus::Warn);
}

#[test]
fn header_analysis_flags_reflected_origin_with_credentials() {
    let headers = BTreeMap::from([
        (
            "access-control-allow-origin".to_owned(),
            "https://app.example".to_owned(),
        ),
        (
            "access-control-allow-credentials".to_owned(),
            "true".to_owned(),
        ),
    ]);
    let analysis = analyze_header_map(&headers, Some("https://app.example"));
    let cors = analysis
        .checks
        .iter()
        .find(|check| check.header == "access-control-allow-origin")
        .unwrap();
    assert_eq!(cors.status, CheckStatus::Fail);
    assert!(cors.detail.contains("reflected"));
}

#[test]
fn cookie_analysis_masks_values_and_flags_issues() {
    let values = vec![
        "session=supersecretvalue; Path=/; SameSite=None".to_owned(),
        "__Host-auth=abc12345; Secure; Path=/admin; Domain=example.com".to_owned(),
        "tracking=xyz; Secure; HttpOnly; SameSite=Strict; Max-Age=99999999".to_owned(),
    ];
    let cookies = analyze_set_cookies(&values, true);
    assert_eq!(cookies.len(), 3);

    let session = &cookies[0];
    assert!(!session.secure);
    assert!(!session.http_only);
    assert!(session.value_preview.starts_with("supe"));
    assert!(session
        .issues
        .iter()
        .any(|issue| issue.message.contains("Secure")));
    assert!(session
        .issues
        .iter()
        .any(|issue| issue.message.contains("HttpOnly")));
    assert!(session
        .issues
        .iter()
        .any(|issue| issue.message.contains("SameSite=None")));

    let host_cookie = &cookies[1];
    assert!(host_cookie
        .issues
        .iter()
        .any(|issue| issue.message.contains("__Host-")));

    let long_lived = &cookies[2];
    assert!(long_lived
        .issues
        .iter()
        .any(|issue| issue.message.contains("Max-Age")));

    let serialized = serde_json::to_string(&cookies).unwrap();
    assert!(!serialized.contains("supersecretvalue"));
    assert!(!serialized.contains("abc12345"));
}

#[test]
fn fingerprints_headers_cookies_meta_and_scripts() {
    let signatures = load_signatures(DEFAULT_SIGNATURES).unwrap();
    let headers = BTreeMap::from([
        ("server".to_owned(), "nginx/1.25.3".to_owned()),
        ("x-powered-by".to_owned(), "PHP/8.2.1".to_owned()),
    ]);
    let cookies = vec!["__cf_bm=abc123; Path=/".to_owned()];
    let html = "<html><head><meta name=\"generator\" content=\"WordPress 6.4.2\">\
        <script src=\"/wp-includes/js/jquery/jquery-3.7.1.min.js\"></script></head></html>";
    let detections = detect(&signatures, &headers, &cookies, html);
    let find = |name: &str| detections.iter().find(|detection| detection.name == name);

    assert_eq!(find("nginx").unwrap().version.as_deref(), Some("1.25.3"));
    assert_eq!(find("PHP").unwrap().version.as_deref(), Some("8.2.1"));
    assert_eq!(find("WordPress").unwrap().version.as_deref(), Some("6.4.2"));
    assert!(find("Cloudflare").is_some());
    assert_eq!(find("jQuery").unwrap().version.as_deref(), Some("3.7.1"));
    assert_eq!(find("nginx").unwrap().confidence, "high");
}

#[tokio::test]
async fn tls_inspect_validates_scope_before_connecting() {
    let guard = Arc::new(ScopeGuard::new(policy("example.com")).unwrap());
    let client = ScopedHttpClient::new(guard);
    let error = tls_inspect(&client, "https://evil.invalid/")
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::ScopeViolation { .. }));
}
