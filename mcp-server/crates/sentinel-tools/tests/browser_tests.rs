//! Browser-session interception, DOM summarization, and availability tests.

use std::sync::Arc;

use chrono::Utc;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy, SentinelError,
};
use sentinel_scope::ScopeGuard;
use sentinel_tools::browser_session::{
    chromium_binary, decide_request, summarize_dom, BrowserSession,
};

fn policy() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("127.0.0.1").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: Vec::new(),
        rate_limit_rps: 1000.0,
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

fn guard() -> Arc<ScopeGuard> {
    Arc::new(ScopeGuard::new(policy()).unwrap())
}

#[tokio::test]
async fn interception_allows_in_scope_and_blocks_out_of_scope() {
    let guard = guard();
    assert!(decide_request(&guard, "http://127.0.0.1/app.js", "GET")
        .await
        .is_ok());

    for url in [
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.5/internal",
        "http://external.invalid/",
    ] {
        let error = decide_request(&guard, url, "GET").await.unwrap_err();
        assert!(
            matches!(error, SentinelError::ScopeViolation { .. }),
            "{url}: {error:?}"
        );
    }

    let error = decide_request(&guard, "file:///etc/passwd", "GET")
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::ScopeViolation { .. }));

    let error = decide_request(&guard, "http://127.0.0.1/", "DELETE")
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::ScopeViolation { .. }));
}

#[test]
fn dom_summary_extracts_links_forms_and_text() {
    let html = "<html><head><title>T</title></head><body>\
        <a href=\"/x\">x</a><form action=\"/submit\" method=\"post\"></form>\
        <script>evil()</script><p>Hello world</p></body></html>";
    let dom = summarize_dom(html, "https://example.com/base", None);
    assert_eq!(dom.title.as_deref(), Some("T"));
    assert!(dom.links.contains(&"https://example.com/x".to_owned()));
    assert_eq!(dom.forms.len(), 1);
    assert_eq!(dom.forms[0].method, "post");
    assert!(dom.text.contains("Hello world"));

    let scoped = summarize_dom(html, "https://example.com/", Some("p"));
    assert_eq!(scoped.text, "Hello world");
}

#[tokio::test]
async fn missing_chromium_returns_structured_error() {
    if chromium_binary().is_some() {
        return; // A browser is available: the launch path needs a real display.
    }
    let artifacts = std::env::temp_dir().join("sentinel-browser-test-artifacts");
    let error = BrowserSession::launch(guard(), "session", artifacts)
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::BrowserUnavailable { .. }));
}
