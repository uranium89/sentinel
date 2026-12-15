//! End-to-end MCP lifecycle over an in-memory stdio duplex transport.

use std::sync::Arc;

use rmcp::model::CallToolRequestParams;
use rmcp::service::RunningService;
use rmcp::{RoleClient, ServiceExt};
use sentinel_server::{AppState, SentinelServer};
use sentinel_store::SessionStore;
use serde_json::{json, Value};
use tempfile::TempDir;

fn arguments(value: &Value) -> serde_json::Map<String, Value> {
    value.as_object().unwrap().clone()
}

struct Harness {
    client: RunningService<RoleClient, ()>,
    server_task: tokio::task::JoinHandle<()>,
    _dir: TempDir,
}

impl Harness {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let session = SessionStore::open(dir.path(), "lifecycle").unwrap();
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

    async fn call(&self, name: &str, arguments_value: &Value) -> rmcp::model::CallToolResult {
        self.client
            .call_tool(
                CallToolRequestParams::new(name.to_owned())
                    .with_arguments(arguments(arguments_value)),
            )
            .await
            .unwrap()
    }

    async fn shutdown(self) {
        self.client.cancel().await.unwrap();
        self.server_task.await.unwrap();
    }
}

const SCOPE: fn() -> Value = || {
    json!({
        "allowed_hosts": ["127.0.0.1"],
        "allowed_paths": ["/"],
        "excluded_paths": ["/admin"],
        "allow_loopback_for_local_benchmark": true,
        "declared_by": "integration-test",
        "basis": "owner"
    })
};

#[tokio::test]
async fn tools_list_exposes_core_tools_with_object_schemas() {
    let harness = Harness::start().await;
    let tools = harness.client.list_tools(None).await.unwrap();
    let names: Vec<String> = tools
        .tools
        .iter()
        .map(|tool| tool.name.to_string())
        .collect();
    for expected in [
        "scope_define",
        "scope_check",
        "finding_create",
        "finding_update",
        "finding_list",
        "http_request",
        "crawl_site",
        "analyze_headers",
        "analyze_cookies",
        "tls_inspect",
        "fingerprint_tech",
        "report_generate",
        "check_exposed_files",
        "analyze_js",
        "scan_dependencies",
        "run_scanner",
        "browser_session",
    ] {
        assert!(
            names.contains(&expected.to_string()),
            "missing {expected}: {names:?}"
        );
    }
    for tool in &tools.tools {
        assert_eq!(
            tool.input_schema.get("type").and_then(Value::as_str),
            Some("object"),
            "tool {} has no object input schema",
            tool.name
        );
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn scoped_tools_fail_closed_before_scope_define() {
    let harness = Harness::start().await;
    let error = harness
        .client
        .call_tool(
            CallToolRequestParams::new("scope_check")
                .with_arguments(arguments(&json!({"url": "http://127.0.0.1/"}))),
        )
        .await
        .unwrap_err();
    let error_text = format!("{error:?}");
    assert!(
        error_text.contains("scope_define") || error_text.contains("ScopeViolation"),
        "unexpected error: {error_text}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn scope_define_enables_scope_check() {
    let harness = Harness::start().await;
    let defined = harness.call("scope_define", &SCOPE()).await;
    assert_ne!(defined.is_error, Some(true), "{defined:?}");
    assert_eq!(
        defined.structured_content.as_ref().unwrap()["configured"],
        true
    );

    let allowed = harness
        .call("scope_check", &json!({"url": "http://127.0.0.1/"}))
        .await;
    assert_eq!(
        allowed.structured_content.as_ref().unwrap()["allowed"],
        true
    );

    let denied = harness
        .call(
            "scope_check",
            &json!({"url": "http://127.0.0.1/admin/delete"}),
        )
        .await;
    assert_eq!(
        denied.structured_content.as_ref().unwrap()["allowed"],
        false
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn finding_create_update_and_list() {
    let harness = Harness::start().await;
    let created = harness
        .call(
            "finding_create",
            &json!({
                "title": "Missing Content-Security-Policy",
                "category": "A05:2021 - Security Misconfiguration",
                "cwe": "CWE-693",
                "severity": "medium",
                "confidence": "high",
                "affected": ["http://127.0.0.1/login"],
                "evidence": [{"type": "tls", "summary": "CN=127.0.0.1"}],
                "description": "No CSP header",
                "impact": "Injection impact increases",
                "remediation": "Send a CSP",
                "references": ["https://owasp.org/"]
            }),
        )
        .await;
    assert_ne!(created.is_error, Some(true), "{created:?}");
    assert_eq!(created.structured_content.as_ref().unwrap()["id"], "F-0001");

    let updated = harness
        .call(
            "finding_update",
            &json!({"id": "F-0001", "status": "verified", "severity": "high"}),
        )
        .await;
    assert_eq!(
        updated.structured_content.as_ref().unwrap()["status"],
        "verified"
    );

    let listed = harness
        .call("finding_list", &json!({"min_severity": "high"}))
        .await;
    assert_eq!(listed.structured_content.as_ref().unwrap()["count"], 1);

    let none = harness
        .call("finding_list", &json!({"status": "fixed"}))
        .await;
    assert_eq!(none.structured_content.as_ref().unwrap()["count"], 0);
    harness.shutdown().await;
}
