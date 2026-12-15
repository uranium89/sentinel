//! `check_exposed_files` and `analyze_js` tests against a local server.

use std::net::SocketAddr;
use std::sync::Arc;

use chrono::Utc;
use sentinel_core::{AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy};
use sentinel_scope::{ScopeGuard, ScopedHttpClient};
use sentinel_tools::analyze_js::{analyze_js_content, analyze_js_url};
use sentinel_tools::check_exposed_files::{check_exposed_files, CheckExposedFilesParams};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SPA_SHELL: &str = "<!doctype html><html><head><title>Single Page App</title>\
    <script src=\"/assets/main.js\"></script></head><body><div id=\"root\">\
    Loading the application shell. This catch-all page is intentionally long so \
    that soft-404 calibration has a realistic fingerprint to compare against, \
    including navigation, footer, and analytics markup that every missing path \
    would otherwise return with a 200 status.</div></body></html>";

const BUNDLE: &str = r#"
fetch('/api/users');
axios.post("/graphql/query", {});
const awsKey = "AKIAIOSFODNN7EXAMPLE";
document.querySelector('#x').innerHTML = data;
eval(code);
//# sourceMappingURL=app.js.map
"#;

fn policy() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("127.0.0.1").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: Vec::new(),
        rate_limit_rps: 5000.0,
        max_concurrency: 4,
        request_budget: 500,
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

fn response(status: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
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
                let mut buf = [0_u8; 8192];
                let read = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let response = match path.as_str() {
                    "/.git/HEAD" => response("200 OK", "text/plain", "ref: refs/heads/main\n"),
                    "/.env" => response(
                        "200 OK",
                        "text/plain",
                        "DB_PASSWORD=supersecret\nAPI_KEY=abc123\n",
                    ),
                    "/backup.zip" => response("200 OK", "application/zip", "PK\u{3}\u{4}payload"),
                    "/swagger.json" => response("404 Not Found", "text/plain", "not found"),
                    "/app.js" => response("200 OK", "application/javascript", BUNDLE),
                    "/app.js.map" => response("200 OK", "application/json", "{\"version\":3}"),
                    _ => response("200 OK", "text/html", SPA_SHELL),
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn exposed_files_suppresses_soft_404_and_redacts_secrets() {
    let addr = spawn_server().await;
    let output = check_exposed_files(
        &client(),
        "session",
        CheckExposedFilesParams {
            base_url: format!("http://{addr}/"),
            paths: None,
            max_paths: None,
        },
    )
    .await
    .unwrap();

    assert_eq!(output.baseline.status, 200);
    let exposed: Vec<&str> = output
        .exposed
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert!(exposed.contains(&".git/HEAD"), "exposed: {exposed:?}");
    assert!(exposed.contains(&".env"), "exposed: {exposed:?}");
    assert!(exposed.contains(&"backup.zip"), "exposed: {exposed:?}");
    assert!(!exposed.contains(&"swagger.json"), "exposed: {exposed:?}");
    assert!(!exposed.contains(&"phpinfo.php"), "exposed: {exposed:?}");
    assert_eq!(output.checked, 9);

    let env = output
        .exposed
        .iter()
        .find(|file| file.path == ".env")
        .unwrap();
    assert!(env.proof.contains("DB_PASSWORD"));
    assert!(env.proof.contains("API_KEY"));
    assert!(!env.proof.contains("supersecret"));
    assert!(!serde_json::to_string(&output)
        .unwrap()
        .contains("supersecret"));
}

#[test]
fn analyze_js_extracts_endpoints_sinks_secrets_and_maps() {
    let analysis = analyze_js_content(BUNDLE);
    assert!(analysis
        .endpoints
        .iter()
        .any(|endpoint| endpoint.value.contains("/api/users")));
    assert!(analysis
        .endpoints
        .iter()
        .any(|endpoint| endpoint.value.contains("/graphql/query")));
    assert!(analysis
        .dom_sinks
        .iter()
        .any(|sink| sink.sink == "innerHTML"));
    assert!(analysis.dom_sinks.iter().any(|sink| sink.sink == "eval("));
    assert!(analysis
        .secrets
        .iter()
        .any(|secret| secret.kind == "aws-access-key"));
    assert_eq!(analysis.source_maps.len(), 1);
    assert_eq!(analysis.source_maps[0].reference, "app.js.map");

    let serialized = serde_json::to_string(&analysis).unwrap();
    assert!(!serialized.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(serialized.contains("[REDACTED"));
}

#[tokio::test]
async fn analyze_js_url_checks_source_map_exposure() {
    let addr = spawn_server().await;
    let analysis = analyze_js_url(&client(), &format!("http://{addr}/app.js"))
        .await
        .unwrap();
    assert_eq!(analysis.source_maps.len(), 1);
    assert_eq!(
        analysis.source_maps[0].resolved_url.as_deref(),
        Some(format!("http://{addr}/app.js.map").as_str())
    );
    assert_eq!(analysis.source_maps[0].exposed, Some(true));
}
