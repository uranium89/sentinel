//! End-to-end passive assessment: scope -> recon -> header/cookie/TLS/fingerprint
//! analysis -> finding -> Markdown/JSON reports against a local mock server.

use std::net::SocketAddr;
use std::sync::Arc;

use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::RunningService;
use rmcp::{RoleClient, ServiceExt};
use sentinel_server::{AppState, SentinelServer};
use sentinel_store::SessionStore;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn arguments(value: &Value) -> serde_json::Map<String, Value> {
    value.as_object().unwrap().clone()
}

async fn spawn_mock_server() -> SocketAddr {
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
                let response = if path == "/" {
                    let body = "<html><head><title>Mock App</title>\
                        <script src=\"/app.js\"></script></head><body>\
                        <a href=\"/page1\">page</a><form action=\"/submit\" method=\"post\"></form>\
                        </body></html>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                         Server: nginx/1.25.3\r\nSet-Cookie: session=abcdef123456; Path=/\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if path == "/robots.txt" || path == "/sitemap.xml" {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\
                     Connection: close\r\n\r\nok"
                        .to_owned()
                };
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

struct Harness {
    client: RunningService<RoleClient, ()>,
    server_task: tokio::task::JoinHandle<()>,
    _dir: TempDir,
}

impl Harness {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let session = SessionStore::open(dir.path(), "passive-e2e").unwrap();
        let state = Arc::new(AppState::new(session));
        let (server_transport, client_transport) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let running = SentinelServer::new(state)
                .serve(server_transport)
                .await
                .unwrap();
            running.waiting().await.unwrap();
        });
        let client = ().serve(client_transport).await.unwrap();
        Self {
            client,
            server_task,
            _dir: dir,
        }
    }

    async fn call(&self, name: &str, arguments_value: &Value) -> CallToolResult {
        self.client
            .call_tool(
                CallToolRequestParams::new(name.to_owned())
                    .with_arguments(arguments(arguments_value)),
            )
            .await
            .unwrap()
    }

    async fn call_ok(&self, name: &str, arguments_value: &Value) -> Value {
        let result = self.call(name, arguments_value).await;
        assert_ne!(result.is_error, Some(true), "{name} failed: {result:?}");
        let debug = format!("{result:?}");
        result
            .structured_content
            .unwrap_or_else(|| panic!("{name}: no structured content: {debug}"))
    }

    async fn shutdown(self) {
        self.client.cancel().await.unwrap();
        self.server_task.await.unwrap();
    }
}

#[tokio::test]
async fn passive_assessment_produces_redacted_markdown_and_json_reports() {
    let target = spawn_mock_server().await;
    let base = format!("http://{target}/");
    let harness = Harness::start().await;

    // 1. Scope with a recorded attestation and a loopback benchmark override.
    let defined = harness
        .call_ok(
            "scope_define",
            &json!({
                "allowed_hosts": ["127.0.0.1"],
                "allowed_paths": ["/"],
                "allow_loopback_for_local_benchmark": true,
                "rate_limit_rps": 1000,
                "request_budget": 200,
                "declared_by": "e2e",
                "basis": "owner"
            }),
        )
        .await;
    assert_eq!(defined["configured"], true);

    // 2. Recon.
    let crawl = harness
        .call_ok(
            "crawl_site",
            &json!({"start_url": base, "max_depth": 1, "max_pages": 10}),
        )
        .await;
    assert_ne!(crawl["pages"].as_array().unwrap().len(), 0);

    // 3. Baseline analysis.
    let headers = harness
        .call_ok("analyze_headers", &json!({"url": base}))
        .await;
    let checks = headers["checks"].as_array().unwrap();
    let csp = checks
        .iter()
        .find(|check| check["header"] == "content-security-policy")
        .unwrap();
    assert_eq!(csp["status"], "fail");

    let cookies = harness
        .call_ok("analyze_cookies", &json!({"url": base}))
        .await;
    let cookie_values = cookies["cookies"].as_array().unwrap();
    assert_ne!(cookie_values.len(), 0);
    assert!(cookie_values[0]["issues"]
        .as_array()
        .unwrap()
        .iter()
        .any(|issue| issue["message"].as_str().unwrap().contains("Secure")));
    assert!(!cookies.to_string().contains("abcdef123456"));

    let tech = harness
        .call_ok("fingerprint_tech", &json!({"url": base}))
        .await;
    assert!(tech["detections"]
        .as_array()
        .unwrap()
        .iter()
        .any(|detection| detection["name"] == "nginx"));

    // 4. Record an evidence-backed finding that contains live-looking secrets.
    let created = harness
        .call_ok(
            "finding_create",
            &json!({
                "title": "Missing Content-Security-Policy",
                "category": "A05:2021 - Security Misconfiguration",
                "cwe": "CWE-693",
                "severity": "medium",
                "confidence": "high",
                "affected": [base],
                "evidence": [{
                    "type": "http",
                    "request": "GET / HTTP/1.1\nAuthorization: Bearer supersecrettoken123",
                    "response": "HTTP/1.1 200 OK\nSet-Cookie: session=abcdef123456",
                    "redacted": false
                }],
                "description": "No CSP header",
                "impact": "Injection impact increases",
                "remediation": "Send a restrictive CSP"
            }),
        )
        .await;
    assert_eq!(created["id"], "F-0001");

    // 5. Markdown report: finding present, secrets absent.
    let markdown = harness
        .call_ok("report_generate", &json!({"format": "markdown"}))
        .await;
    let markdown = markdown["content"].as_str().unwrap();
    assert!(markdown.contains("F-0001"));
    assert!(markdown.contains("Missing Content-Security-Policy"));
    assert!(!markdown.contains("supersecrettoken123"));
    assert!(!markdown.contains("abcdef123456"));

    // 6. JSON report: versioned schema, redacted evidence.
    let json_report = harness
        .call_ok("report_generate", &json!({"format": "json"}))
        .await;
    let json_text = json_report["content"].as_str().unwrap();
    let report: Value = serde_json::from_str(json_text).unwrap();
    assert_eq!(report["schema_version"], "1.0");
    assert_eq!(report["summary"]["total"], 1);
    assert_eq!(report["findings"][0]["id"], "F-0001");
    assert!(!json_text.contains("supersecrettoken123"));
    assert!(!json_text.contains("abcdef123456"));

    harness.shutdown().await;
}
