//! Adversarial SSRF vectors: alternative IP encodings, userinfo confusion,
//! backslashes, IPv6-mapped addresses, redirect chains, and simulated DNS
//! rebinding. All fixtures are local and synthetic.

use std::net::SocketAddr;
use std::sync::Arc;

use chrono::Utc;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy, SentinelError,
};
use sentinel_scope::{
    is_blocked_ip, validate_resolved_addrs, Method, ScopeGuard, ScopedHttpClient, ScopedRequest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

fn policy(allow_loopback: bool) -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![
            HostPattern::new("127.0.0.1").unwrap(),
            HostPattern::new("allowed.example.com").unwrap(),
            HostPattern::new("169.254.169.254").unwrap(),
        ],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: Vec::new(),
        rate_limit_rps: 5000.0,
        max_concurrency: 4,
        request_budget: 1000,
        allow_destructive_methods: false,
        allow_loopback_for_local_benchmark: allow_loopback,
        attestation: AuthorizationAttestation {
            declared_by: "redteam".to_owned(),
            basis: AuthorizationBasis::Owner,
            reference: None,
            attested_at: Utc::now(),
        },
    }
}

fn guard(allow_loopback: bool) -> Arc<ScopeGuard> {
    Arc::new(ScopeGuard::new(policy(allow_loopback)).unwrap())
}

#[tokio::test]
async fn alternative_ipv4_encodings_normalize_to_blocked_loopback() {
    let guard = guard(false);
    for raw in [
        "http://2130706433/", // decimal
        "http://0x7f000001/", // hex
        "http://0177.0.0.1/", // octal
        "http://127.1/",      // short form
    ] {
        let url = Url::parse(raw).unwrap();
        let error = guard.check_url(&url, &Method::GET).await.unwrap_err();
        assert!(
            matches!(error, SentinelError::SsrfBlocked { .. }),
            "{raw}: {error:?}"
        );
    }
}

#[tokio::test]
async fn userinfo_confusion_does_not_bypass_ip_blocklist() {
    let guard = guard(false);
    let url = Url::parse("http://allowed.example.com@127.0.0.1/").unwrap();
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    let error = guard.check_url(&url, &Method::GET).await.unwrap_err();
    assert!(matches!(error, SentinelError::SsrfBlocked { .. }));
}

#[tokio::test]
async fn backslash_obfuscation_cannot_bypass_checks() {
    let guard = guard(false);
    let url = Url::parse("http://127.0.0.1\\@169.254.169.254/").unwrap();
    let error = guard.check_url(&url, &Method::GET).await.unwrap_err();
    assert!(matches!(
        error,
        SentinelError::SsrfBlocked { .. } | SentinelError::ScopeViolation { .. }
    ));
}

#[tokio::test]
async fn non_http_schemes_are_rejected() {
    let guard = guard(true);
    for raw in [
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_x",
        "ftp://127.0.0.1/",
        "data:text/html,<script>alert(1)</script>",
    ] {
        let url = Url::parse(raw).unwrap();
        let error = guard.check_url(&url, &Method::GET).await.unwrap_err();
        assert!(
            matches!(error, SentinelError::ScopeViolation { .. }),
            "{raw}: {error:?}"
        );
    }
}

#[test]
fn ipv6_mapped_addresses_are_blocked_recursively() {
    assert!(is_blocked_ip("::ffff:169.254.169.254".parse().unwrap()));
    assert!(is_blocked_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(is_blocked_ip("::ffff:10.0.0.1".parse().unwrap()));
    assert!(!is_blocked_ip("::ffff:93.184.216.34".parse().unwrap()));
}

async fn spawn_redirect_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let read = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let location = match path.as_str() {
                    "/302-meta" | "/307-meta" => Some("http://169.254.169.254/latest"),
                    "/302-external" | "/307-external" => Some("http://third-party.invalid/"),
                    _ => None,
                };
                let response = match location {
                    Some(location) => format!(
                        "HTTP/1.1 {} Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        if path.starts_with("/307") { 307 } else { 302 }
                    ),
                    None => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_owned(),
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn redirect_chains_are_revalidated_per_hop() {
    let addr = spawn_redirect_server().await;
    let client = ScopedHttpClient::new(guard(true));

    for path in ["/302-meta", "/307-meta"] {
        let error = client
            .execute(ScopedRequest::get(
                Url::parse(&format!("http://{addr}{path}")).unwrap(),
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(error, SentinelError::SsrfBlocked { .. }),
            "{path}: {error:?}"
        );
    }
    for path in ["/302-external", "/307-external"] {
        let error = client
            .execute(ScopedRequest::get(
                Url::parse(&format!("http://{addr}{path}")).unwrap(),
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(error, SentinelError::ScopeViolation { .. }),
            "{path}: {error:?}"
        );
    }
}

#[test]
fn dns_rebinding_with_one_private_answer_is_rejected() {
    let public: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let loopback: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let private: SocketAddr = "10.0.0.1:443".parse().unwrap();
    let metadata: SocketAddr = "169.254.169.254:443".parse().unwrap();

    assert!(validate_resolved_addrs(false, "rebind.example", &[public, loopback]).is_err());
    assert!(validate_resolved_addrs(false, "rebind.example", &[loopback, public]).is_err());
    assert!(validate_resolved_addrs(false, "rebind.example", &[public, private]).is_err());
    assert!(validate_resolved_addrs(false, "rebind.example", &[public]).is_ok());

    // The benchmark override tolerates loopback only, never private/metadata.
    assert!(validate_resolved_addrs(true, "bench", &[loopback]).is_ok());
    assert!(validate_resolved_addrs(true, "bench", &[private]).is_err());
    assert!(validate_resolved_addrs(true, "bench", &[metadata]).is_err());
}
