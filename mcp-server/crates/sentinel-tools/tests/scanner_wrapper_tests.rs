//! `run_scanner` policy, argv, parsing, and scope-rejection tests.

use std::sync::Arc;

use chrono::Utc;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy, SentinelError,
};
use sentinel_scope::{ScopeGuard, ScopedHttpClient};
use sentinel_tools::run_scanner::{
    build_scanner_argv, load_profiles, parse_nuclei_jsonl, parse_zap_json, resolve_binary,
    run_scanner, RunScannerParams,
};
use url::Url;

fn policy() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("127.0.0.1").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: Vec::new(),
        rate_limit_rps: 5.0,
        max_concurrency: 2,
        request_budget: 100,
        allow_destructive_methods: false,
        allow_loopback_for_local_benchmark: true,
        attestation: AuthorizationAttestation {
            declared_by: "tester".to_owned(),
            basis: AuthorizationBasis::Owner,
            reference: None,
            attested_at: Utc::now(),
        },
    }
}

fn client() -> ScopedHttpClient {
    let guard = Arc::new(ScopeGuard::new(policy()).unwrap());
    ScopedHttpClient::new(guard)
}

fn params(scanner: &str, target: &str, profile: Option<&str>) -> RunScannerParams {
    RunScannerParams {
        scanner: scanner.to_owned(),
        target_url: target.to_owned(),
        profile: profile.map(ToOwned::to_owned),
        timeout_secs: None,
    }
}

#[test]
fn nuclei_argv_enforces_safe_filters_and_rate_limit() {
    let profiles = load_profiles().unwrap();
    let profile = &profiles.profiles["nuclei-passive"];
    let url = Url::parse("http://127.0.0.1/").unwrap();
    let (binary, args) = build_scanner_argv(profile, &url, 5.0, None, 120).unwrap();

    assert_eq!(binary, "nuclei");
    let pair = |flag: &str| {
        args.windows(2)
            .find(|window| window[0] == flag)
            .map(|window| window[1].clone())
    };
    assert_eq!(pair("-target").as_deref(), Some("http://127.0.0.1/"));
    assert_eq!(pair("-rl").as_deref(), Some("5"));
    let tags = pair("-tags").unwrap();
    for tag in ["misconfig", "exposure", "tech", "ssl", "headers"] {
        assert!(tags.contains(tag), "tags: {tags}");
    }
    let excluded = pair("-exclude-tags").unwrap();
    for tag in ["dos", "fuzz", "intrusive", "sqli", "rce"] {
        assert!(excluded.contains(tag), "exclude: {excluded}");
    }
    assert!(args.contains(&"-no-interactsh".to_owned()));
    assert!(args.contains(&"-disable-update-check".to_owned()));
    assert!(args.contains(&"-jsonl".to_owned()));
}

#[tokio::test]
async fn out_of_scope_target_is_rejected_before_spawn() {
    let error = run_scanner(
        &client(),
        "session",
        params("nuclei", "http://169.254.169.254/latest/meta-data", None),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SentinelError::ScopeViolation { .. }));
}

#[tokio::test]
async fn unknown_profile_is_rejected() {
    let error = run_scanner(
        &client(),
        "session",
        params("nuclei", "http://127.0.0.1/", Some("intrusive-exploit")),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SentinelError::InvalidInput { .. }));
}

#[tokio::test]
async fn unsupported_scanner_is_rejected() {
    let error = run_scanner(
        &client(),
        "session",
        params("sqlmap", "http://127.0.0.1/", None),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SentinelError::InvalidInput { .. }));
}

#[test]
fn nuclei_jsonl_is_normalized_and_sanitized() {
    let findings = parse_nuclei_jsonl(
        "{\"template-id\":\"missing-csp\",\"info\":{\"name\":\"Missing CSP\",\"severity\":\"MEDIUM\",\"description\":\"desc\"},\"matched-at\":\"http://127.0.0.1/\"}\nnot json\n{\"template-id\":\"xss\\u001b[31m\",\"info\":{\"name\":\"X\",\"severity\":\"high\"},\"matched-at\":\"http://127.0.0.1/a\"}\n",
    );
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].template_id, "missing-csp");
    assert_eq!(findings[0].severity, "medium");
    assert!(!findings[1].template_id.contains('\u{1b}'));
}

#[test]
fn zap_json_is_normalized() {
    let report = r#"{"site":[{"alerts":[{"pluginid":"10020","name":"Missing CSP","riskdesc":"Medium (Medium)","desc":"d","instances":[{"uri":"http://127.0.0.1/"}]}]}]}"#;
    let findings = parse_zap_json(report);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].template_id, "10020");
    assert_eq!(findings[0].matched_at, "http://127.0.0.1/");
    assert!(findings[0].severity.contains("medium"));
    assert!(parse_zap_json("not json").is_empty());
}

#[test]
fn binary_resolution_enforces_allowlist() {
    assert!(matches!(
        resolve_binary("curl"),
        Err(SentinelError::InvalidInput { .. })
    ));
    match resolve_binary("nuclei") {
        Ok(path) => assert!(path.ends_with("nuclei")),
        Err(SentinelError::ScannerUnavailable { .. }) => {}
        Err(other) => panic!("unexpected error: {other:?}"),
    }
}
