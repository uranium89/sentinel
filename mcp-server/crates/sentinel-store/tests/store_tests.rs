//! Session persistence, finding CRUD/dedup, audit log, and memory auth tests.

use chrono::Utc;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, Evidence, FindingStatus, HostPattern,
    ScopePolicy, SentinelError, Severity,
};
use sentinel_store::{
    AuditEntry, FindingFilter, FindingUpdate, MemoryAuthStore, NewFinding, SessionStore,
};
use tempfile::TempDir;
use url::Url;

fn policy() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("example.com").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: vec!["/admin".to_owned()],
        rate_limit_rps: 5.0,
        max_concurrency: 4,
        request_budget: 500,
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

fn finding_input(title: &str, url: &str) -> NewFinding {
    let mut input = NewFinding::new(
        title,
        "A05:2021 - Security Misconfiguration",
        Severity::Medium,
    );
    input.affected = vec![Url::parse(url).unwrap()];
    input.evidence = vec![Evidence::Tls {
        summary: "CN=example.com".to_owned(),
    }];
    input
}

#[test]
fn persists_scope_findings_and_resumes() {
    let dir = TempDir::new().unwrap();
    let mut store = SessionStore::create(dir.path(), "session-1", policy()).unwrap();
    assert!(store.scope().is_some());
    let first = store
        .create_finding(finding_input("Missing CSP", "https://example.com/login"))
        .unwrap();
    assert_eq!(first.id, "F-0001");
    drop(store);

    assert!(dir.path().join("session-1/scope.json").exists());
    assert!(dir.path().join("session-1/findings.json").exists());

    let mut resumed = SessionStore::open(dir.path(), "session-1").unwrap();
    assert_eq!(resumed.findings().len(), 1);
    assert!(resumed.scope().is_some());
    let second = resumed
        .create_finding(finding_input("Missing HSTS", "https://example.com/"))
        .unwrap();
    assert_eq!(second.id, "F-0002");
}

#[test]
fn assigns_sequential_ids() {
    let dir = TempDir::new().unwrap();
    let mut store = SessionStore::open(dir.path(), "seq").unwrap();
    let ids: Vec<String> = (0..3)
        .map(|index| {
            store
                .create_finding(finding_input(
                    &format!("Finding {index}"),
                    &format!("https://example.com/p{index}"),
                ))
                .unwrap()
                .id
        })
        .collect();
    assert_eq!(ids, ["F-0001", "F-0002", "F-0003"]);
}

#[test]
fn deduplicates_by_fingerprint_and_merges_evidence() {
    let dir = TempDir::new().unwrap();
    let mut store = SessionStore::open(dir.path(), "dedup").unwrap();
    let first = store
        .create_finding(finding_input("Missing CSP", "https://example.com/login"))
        .unwrap();
    let second = store
        .create_finding(finding_input(
            "Missing CSP",
            "https://example.com/login?next=/home",
        ))
        .unwrap();
    assert_eq!(first.id, second.id);
    assert_eq!(store.findings().len(), 1);
    assert_eq!(store.findings()[0].affected.len(), 2);
    // Re-adding identical evidence does not duplicate it.
    let third = store
        .create_finding(finding_input("Missing CSP", "https://example.com/login"))
        .unwrap();
    assert_eq!(third.id, first.id);
    assert_eq!(store.findings()[0].evidence.len(), 1);
}

#[test]
fn updates_and_filters_findings() {
    let dir = TempDir::new().unwrap();
    let mut store = SessionStore::open(dir.path(), "filters").unwrap();
    let finding = store
        .create_finding(finding_input("Missing CSP", "https://example.com/login"))
        .unwrap();
    let updated = store
        .update_finding(
            &finding.id,
            FindingUpdate {
                status: Some(FindingStatus::Verified),
                severity: Some(Severity::High),
                ..FindingUpdate::default()
            },
        )
        .unwrap();
    assert_eq!(updated.status, FindingStatus::Verified);
    assert_eq!(updated.severity, Severity::High);

    let filter = FindingFilter {
        min_severity: Some(Severity::High),
        status: Some(FindingStatus::Verified),
        ..FindingFilter::default()
    };
    assert_eq!(store.list_findings(&filter).len(), 1);
    let none = FindingFilter {
        status: Some(FindingStatus::Fixed),
        ..FindingFilter::default()
    };
    assert_eq!(store.list_findings(&none).len(), 0);
    assert!(matches!(
        store.update_finding("F-9999", FindingUpdate::default()),
        Err(SentinelError::NotFound { .. })
    ));
}

#[test]
fn rejects_path_traversal_session_ids() {
    let dir = TempDir::new().unwrap();
    for bad in ["../evil", "..", "a/b", "", "has space"] {
        let result = SessionStore::open(dir.path(), bad);
        assert!(
            matches!(result, Err(SentinelError::InvalidInput { .. })),
            "{bad:?} should be rejected"
        );
    }
}

#[test]
fn audit_log_is_append_only_and_records_blocks() {
    let dir = TempDir::new().unwrap();
    let store = SessionStore::open(dir.path(), "audit").unwrap();
    store
        .append_audit(
            &AuditEntry::allowed("audit", "http_request", "GET", "https://example.com/")
                .with_status(200),
        )
        .unwrap();
    store
        .append_audit(&AuditEntry::blocked(
            "audit",
            "http_request",
            "GET",
            "http://169.254.169.254/",
            "SSRF blocked",
        ))
        .unwrap();
    let entries = store.read_audit().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries[0].allowed);
    assert!(!entries[1].allowed);
    assert_eq!(entries[1].block_reason.as_deref(), Some("SSRF blocked"));
    assert!(dir.path().join("audit/audit.jsonl").exists());
}

#[test]
fn memory_auth_store_never_leaks_secrets_in_debug() {
    let mut store = MemoryAuthStore::new();
    store.set_header("user", "Authorization", "Bearer super-secret-token");
    store.set_cookie("user", "session", "cookie-secret");

    let profile = store.profile("user").unwrap();
    assert_eq!(
        profile.header("Authorization"),
        Some("Bearer super-secret-token")
    );
    assert_eq!(profile.cookie("session"), Some("cookie-secret"));
    assert_eq!(
        profile.header_names().collect::<Vec<_>>(),
        ["Authorization"]
    );
    let debug = format!("{store:?}{profile:?}");
    assert!(!debug.contains("super-secret-token"));
    assert!(!debug.contains("cookie-secret"));

    assert!(store.remove_profile("user"));
    assert!(store.profile("user").is_none());
    assert!(!store.remove_profile("user"));
}
