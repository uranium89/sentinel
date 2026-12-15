//! Auth headers are injected into scoped requests but never persisted.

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

async fn spawn_echo_server() -> SocketAddr {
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
                let headers: Vec<&str> = request
                    .lines()
                    .take_while(|line| !line.is_empty())
                    .collect();
                let body = headers.join("\n");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

struct Harness {
    client: RunningService<RoleClient, ()>,
    server_task: tokio::task::JoinHandle<()>,
    dir: TempDir,
}

impl Harness {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let session = SessionStore::open(dir.path(), "auth-e2e").unwrap();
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
            dir,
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
        result.structured_content.unwrap()
    }

    async fn shutdown(self) {
        self.client.cancel().await.unwrap();
        self.server_task.await.unwrap();
    }
}

#[tokio::test]
async fn auth_profile_headers_are_injected_and_never_written_to_disk() {
    let target = spawn_echo_server().await;
    let harness = Harness::start().await;

    harness
        .call_ok(
            "scope_define",
            &json!({
                "allowed_hosts": ["127.0.0.1"],
                "allowed_paths": ["/"],
                "allow_loopback_for_local_benchmark": true,
                "rate_limit_rps": 1000,
                "request_budget": 100,
                "declared_by": "auth-e2e",
                "basis": "owner"
            }),
        )
        .await;

    let summary = harness
        .call_ok(
            "auth_profile_set",
            &json!({
                "profile": "user",
                "headers": {"Authorization": "Bearer topsecret123", "X-Api-Key": "keyvalue456"},
                "cookies": {"sid": "cookie789"}
            }),
        )
        .await;
    assert_eq!(summary["profile"], "user");
    assert!(!summary.to_string().contains("topsecret123"));

    let response = harness
        .call_ok(
            "http_request",
            &json!({
                "url": format!("http://{target}/echo"),
                "auth_profile": "user"
            }),
        )
        .await;
    let body = response["body"]["body"].as_str().unwrap();
    assert!(body.contains("Bearer topsecret123"), "body: {body}");
    assert!(body.contains("keyvalue456"), "body: {body}");
    assert!(body.contains("sid=cookie789"), "body: {body}");

    let session_dir = harness.dir.path().join("auth-e2e");
    for entry in std::fs::read_dir(&session_dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let content = std::fs::read_to_string(&path).unwrap();
        for secret in ["topsecret123", "keyvalue456", "cookie789"] {
            assert!(
                !content.contains(secret),
                "{} leaked {secret}",
                path.display()
            );
        }
    }

    let cleared = harness
        .call_ok("auth_profile_clear", &json!({"profile": "user"}))
        .await;
    assert_eq!(cleared["cleared"], true);

    harness.shutdown().await;
}

#[tokio::test]
async fn ingest_api_schema_from_in_scope_url() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0_u8; 4096];
            let _ = socket.read(&mut buf).await;
            let body = r#"{"openapi":"3.0.0","info":{"title":"Remote","version":"1"},"paths":{"/a":{"get":{}}}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });

    let harness = Harness::start().await;
    harness
        .call_ok(
            "scope_define",
            &json!({
                "allowed_hosts": ["127.0.0.1"],
                "allowed_paths": ["/"],
                "allow_loopback_for_local_benchmark": true,
                "rate_limit_rps": 1000,
                "declared_by": "schema-e2e",
                "basis": "owner"
            }),
        )
        .await;
    let inventory = harness
        .call_ok(
            "ingest_api_schema",
            &json!({"url": format!("http://{addr}/openapi.json")}),
        )
        .await;
    assert_eq!(inventory["kind"], "openapi");
    assert_eq!(inventory["title"], "Remote");
    assert_eq!(inventory["routes"][0]["method"], "GET");
    harness.shutdown().await;
}
