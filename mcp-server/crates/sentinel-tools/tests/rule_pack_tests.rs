//! Rule-pack loading, validation, `ReDoS` bounds, and evaluation tests.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use chrono::Utc;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy, SentinelError,
};
use sentinel_scope::{ScopeGuard, ScopedHttpClient};
use sentinel_tools::rule_pack::{
    compile_rule_pack, evaluate_rules, load_rule_packs, TargetData, MAX_RULE_PACK_BYTES,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

const VALID_PACK: &str = r#"
name: custom-pack
version: "1.2"
rules:
  - id: R-1
    title: Missing X-Test-Security
    header: x-test-security
    severity: low
    cwe: CWE-693
  - id: R-2
    title: Bad server banner
    header: server
    pattern: '(?i)nginx/[0-9.]+'
    severity: info
  - id: R-3
    title: Debug marker in body
    pattern: 'DEBUG_MODE_ENABLED'
    severity: high
    remediation: Disable debug mode.
  - id: R-4
    title: Exposed server-status
    path: server-status
    severity: medium
"#;

fn policy() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("127.0.0.1").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: Vec::new(),
        rate_limit_rps: 5000.0,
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

fn headers() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("server".to_owned(), "nginx/1.25.3".to_owned()),
        ("content-type".to_owned(), "text/html".to_owned()),
    ])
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
                let mut buf = [0_u8; 4096];
                let read = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/");
                let response = if path.starts_with("/server-status") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn evaluates_header_body_and_path_rules() {
    let addr = spawn_server().await;
    let page = Url::parse(&format!("http://{addr}/")).unwrap();
    let pack = compile_rule_pack(VALID_PACK).unwrap();
    let header_map = headers();
    let body = "<html>DEBUG_MODE_ENABLED</html>";
    let target = TargetData {
        headers: &header_map,
        body,
        page_url: &page,
    };
    let matches = evaluate_rules(Some(&client()), &[pack], &target)
        .await
        .unwrap();
    let ids: Vec<&str> = matches.iter().map(|entry| entry.rule_id.as_str()).collect();
    assert!(ids.contains(&"R-1"), "header-absent: {ids:?}");
    assert!(ids.contains(&"R-2"), "header-regex: {ids:?}");
    assert!(ids.contains(&"R-3"), "body-regex: {ids:?}");
    assert!(ids.contains(&"R-4"), "path: {ids:?}");
    assert_eq!(ids.len(), 4);
}

#[tokio::test]
async fn path_rules_require_a_scope_client() {
    let addr = spawn_server().await;
    let page = Url::parse(&format!("http://{addr}/")).unwrap();
    let pack = compile_rule_pack(VALID_PACK).unwrap();
    let header_map = headers();
    let target = TargetData {
        headers: &header_map,
        body: "",
        page_url: &page,
    };
    let error = evaluate_rules(None, &[pack], &target).await.unwrap_err();
    assert!(matches!(error, SentinelError::InvalidInput { .. }));
}

#[test]
fn loads_packs_from_a_directory() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("custom.yaml"), VALID_PACK).unwrap();
    let packs = load_rule_packs(dir.path()).unwrap();
    assert_eq!(packs.len(), 1);
    assert_eq!(packs[0].name, "custom-pack");
    assert_eq!(packs[0].rules.len(), 4);
    assert!(matches!(
        load_rule_packs(&dir.path().join("missing")),
        Err(SentinelError::InvalidInput { .. })
    ));
}

#[test]
fn rejects_invalid_packs() {
    // Malformed YAML.
    assert!(compile_rule_pack("name: [unclosed").is_err());
    // Missing name/version.
    assert!(compile_rule_pack("rules: []").is_err());
    // Ambiguous matcher (header + path).
    let ambiguous = r#"
name: bad
version: "1"
rules:
  - id: B-1
    title: Ambiguous
    header: server
    path: admin
    severity: low
"#;
    assert!(compile_rule_pack(ambiguous).is_err());
    // Path traversal.
    let traversal = r#"
name: bad
version: "1"
rules:
  - id: B-2
    title: Traversal
    path: ../../etc/passwd
    severity: low
"#;
    assert!(compile_rule_pack(traversal).is_err());
    // Header with CRLF is inert (validated at request time), but an invalid regex must fail.
    let bad_regex = r#"
name: bad
version: "1"
rules:
  - id: B-3
    title: Bad regex
    pattern: '(unclosed'
    severity: low
"#;
    assert!(compile_rule_pack(bad_regex).is_err());
}

#[test]
fn rejects_oversized_files_and_redos_regexes() {
    let dir = TempDir::new().unwrap();
    let oversized = format!(
        "name: huge\nversion: \"1\"\nrules: []\n# {}",
        "a".repeat(MAX_RULE_PACK_BYTES)
    );
    std::fs::write(dir.path().join("huge.yaml"), oversized).unwrap();
    assert!(load_rule_packs(dir.path()).is_err());

    let redos = r#"
name: redos
version: "1"
rules:
  - id: X-1
    title: Huge regex
    pattern: '(?:a|b){100000}'
    severity: low
"#;
    assert!(compile_rule_pack(redos).is_err());
}
