//! Scope-guard, rate-limit, budget, and scoped-HTTP-client contract tests.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use reqwest::{Method, StatusCode};
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy, SentinelError,
};
use sentinel_scope::{is_blocked_ip, ScopeGuard, ScopedHttpClient, ScopedRequest};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

fn policy() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("127.0.0.1").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: vec!["/admin".to_owned()],
        rate_limit_rps: 1000.0,
        max_concurrency: 4,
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

fn make_guard(policy: ScopePolicy) -> Arc<ScopeGuard> {
    Arc::new(ScopeGuard::new(policy).unwrap())
}

fn url(raw: &str) -> Url {
    Url::parse(raw).unwrap()
}

#[tokio::test]
async fn blocks_out_of_scope_host() {
    let guard = make_guard(policy());
    let error = guard
        .check_url(&url("https://evil.example/"), &Method::GET)
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::ScopeViolation { .. }));
}

#[tokio::test]
async fn blocks_excluded_path() {
    let guard = make_guard(policy());
    let error = guard
        .check_url(&url("http://127.0.0.1/admin/delete"), &Method::GET)
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::ScopeViolation { .. }));
}

#[tokio::test]
async fn blocks_non_http_schemes() {
    let guard = make_guard(policy());
    let error = guard
        .check_url(&url("file:///etc/passwd"), &Method::GET)
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::ScopeViolation { .. }));
}

#[tokio::test]
async fn blocks_destructive_methods_unless_allowed() {
    let guard = make_guard(policy());
    for method in [Method::POST, Method::PUT, Method::PATCH] {
        let error = guard
            .check_url(&url("http://127.0.0.1/"), &method)
            .await
            .unwrap_err();
        assert!(matches!(error, SentinelError::ScopeViolation { .. }));
    }

    let mut permissive = policy();
    permissive.allow_destructive_methods = true;
    let guard = make_guard(permissive);
    for method in [Method::POST, Method::PUT, Method::PATCH] {
        assert!(guard
            .check_url(&url("http://127.0.0.1/"), &method)
            .await
            .is_ok());
    }
    // DELETE is never allowed, even with destructive methods enabled.
    let error = guard
        .check_url(&url("http://127.0.0.1/"), &Method::DELETE)
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::ScopeViolation { .. }));
}

#[tokio::test]
async fn blocks_loopback_without_benchmark_override() {
    let mut strict = policy();
    strict.allowed_hosts = vec![HostPattern::new("localhost").unwrap()];
    strict.allow_loopback_for_local_benchmark = false;
    let guard = make_guard(strict);
    let error = guard
        .check_url(&url("http://localhost/"), &Method::GET)
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::SsrfBlocked { .. }));

    let mut permissive = policy();
    permissive.allowed_hosts = vec![HostPattern::new("localhost").unwrap()];
    let guard = make_guard(permissive);
    assert!(guard
        .check_url(&url("http://localhost/"), &Method::GET)
        .await
        .is_ok());
}

#[tokio::test]
async fn blocks_metadata_ip_even_with_override() {
    let mut permissive = policy();
    permissive.allowed_hosts = vec![HostPattern::new("169.254.169.254").unwrap()];
    let guard = make_guard(permissive);
    let error = guard
        .check_url(
            &url("http://169.254.169.254/latest/meta-data"),
            &Method::GET,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::SsrfBlocked { .. }));
    assert!(is_blocked_ip("169.254.169.254".parse().unwrap()));
}

#[tokio::test]
async fn enforces_request_budget() {
    let mut limited = policy();
    limited.request_budget = 2;
    let guard = make_guard(limited);
    guard.acquire_request().await.unwrap();
    guard.acquire_request().await.unwrap();
    assert_eq!(guard.remaining_budget(), 0);
    let error = guard.acquire_request().await.unwrap_err();
    assert!(matches!(error, SentinelError::BudgetExhausted));
}

#[tokio::test]
async fn enforces_rate_limit() {
    let mut limited = policy();
    limited.rate_limit_rps = 5.0;
    limited.request_budget = 10;
    let guard = make_guard(limited);
    let started = Instant::now();
    for _ in 0..6 {
        guard.acquire_request().await.unwrap();
    }
    // 5 burst tokens are available immediately; the 6th waits ~200 ms.
    assert!(
        started.elapsed() >= Duration::from_millis(150),
        "expected rate limiting delay, elapsed {:?}",
        started.elapsed()
    );
}

async fn spawn_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let read = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]);
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let response = if path.starts_with("/redirect-out") {
                    "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else if path.starts_with("/redirect-excluded") {
                    "HTTP/1.1 302 Found\r\nLocation: /admin/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else if path.starts_with("/redirect-in") {
                    "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_owned()
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn executes_requests_and_follows_in_scope_redirects() {
    let addr = spawn_server().await;
    let client = ScopedHttpClient::new(make_guard(policy())).with_timeout(Duration::from_secs(5));

    let response = client
        .execute(ScopedRequest::get(url(&format!("http://{addr}/ok"))))
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, b"hello");
    assert_eq!(response.redirects.len(), 0);

    let response = client
        .execute(ScopedRequest::get(url(&format!(
            "http://{addr}/redirect-in"
        ))))
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.redirects.len(), 1);
    assert_eq!(response.final_url.path(), "/final");
}

#[tokio::test]
async fn revalidates_redirect_targets() {
    let addr = spawn_server().await;
    let mut redirect_policy = policy();
    redirect_policy.allowed_hosts = vec![
        HostPattern::new("127.0.0.1").unwrap(),
        HostPattern::new("169.254.169.254").unwrap(),
    ];
    let client =
        ScopedHttpClient::new(make_guard(redirect_policy)).with_timeout(Duration::from_secs(5));

    let error = client
        .execute(ScopedRequest::get(url(&format!(
            "http://{addr}/redirect-out"
        ))))
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::SsrfBlocked { .. }));

    let error = client
        .execute(ScopedRequest::get(url(&format!(
            "http://{addr}/redirect-excluded"
        ))))
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::ScopeViolation { .. }));
}
