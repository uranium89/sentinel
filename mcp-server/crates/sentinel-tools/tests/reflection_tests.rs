//! Reflection probing tests: contexts, encoding state, and non-reflection.

use std::net::SocketAddr;
use std::sync::Arc;

use chrono::Utc;
use sentinel_core::{AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy};
use sentinel_scope::{ScopeGuard, ScopedHttpClient};
use sentinel_tools::probe_reflection::{
    probe_reflection, ProbeReflectionParams, ReflectionContext,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn policy() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("127.0.0.1").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: Vec::new(),
        rate_limit_rps: 5000.0,
        max_concurrency: 4,
        request_budget: 500,
        allow_destructive_methods: true,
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

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn read_request(socket: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        let read = socket.read(&mut buf).await.unwrap_or(0);
        if read == 0 {
            break;
        }
        data.extend_from_slice(&buf[..read]);
        let text = String::from_utf8_lossy(&data).into_owned();
        if let Some(header_end) = text.find("\r\n\r\n") {
            let content_length = text[..header_end]
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            if data.len() >= header_end + 4 + content_length {
                return text;
            }
        }
    }
    String::from_utf8_lossy(&data).into_owned()
}

fn query_value(request_line: &str, name: &str) -> Option<String> {
    let query = request_line.split_once('?')?.1.split(' ').next()?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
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
                let request = read_request(&mut socket).await;
                let request_line = request.lines().next().unwrap_or("").to_owned();
                let path = request_line.split_whitespace().nth(1).unwrap_or("/");
                let body = request.split_once("\r\n\r\n").map_or("", |(_, body)| body);
                let query = query_value(&request_line, "q").unwrap_or_default();
                let form = url::form_urlencoded::parse(body.as_bytes())
                    .find(|(key, _)| key == "q")
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default();
                let json = serde_json::from_str::<serde_json::Value>(body)
                    .ok()
                    .and_then(|value| {
                        value
                            .get("q")
                            .and_then(|v| v.as_str())
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_default();
                let (content_type, response_body) = if path.starts_with("/echo-escaped") {
                    ("text/html", format!("<div>{}</div>", escape_html(&query)))
                } else if path.starts_with("/echo-attr") {
                    ("text/html", format!("<input value=\"{query}\">"))
                } else if path.starts_with("/echo-script") {
                    ("text/html", format!("<script>var x = '{query}';</script>"))
                } else if path.starts_with("/echo-json") {
                    (
                        "application/json",
                        serde_json::json!({"q": query}).to_string(),
                    )
                } else if path.starts_with("/echo-form") {
                    ("text/html", format!("<p>{form}</p>"))
                } else if path.starts_with("/echo-body-json") {
                    (
                        "application/json",
                        serde_json::json!({"q": json}).to_string(),
                    )
                } else if path.starts_with("/no-reflect") {
                    ("text/html", "<p>nothing here</p>".to_owned())
                } else {
                    ("text/html", format!("<div>{query}</div>"))
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

async fn probe(
    addr: SocketAddr,
    path: &str,
    location: &str,
    check_encoding: bool,
) -> ProbeReflectionOutput {
    probe_reflection(
        &client(),
        "session",
        ProbeReflectionParams {
            url: format!("http://{addr}{path}"),
            method: None,
            params: vec!["q".to_owned()],
            location: location.to_owned(),
            check_encoding: Some(check_encoding),
            headers: None,
        },
    )
    .await
    .unwrap()
}

use sentinel_tools::probe_reflection::ProbeReflectionOutput;

#[tokio::test]
async fn detects_unencoded_html_reflection() {
    let addr = spawn_server().await;
    let output = probe(addr, "/echo-html", "query", true).await;
    let reflection = &output.reflections[0];
    assert!(reflection.reflected);
    assert!(reflection
        .locations
        .iter()
        .any(|location| location.context == ReflectionContext::HtmlText));
    assert!(reflection.encoding.raw_special_chars);
    assert!(!reflection.encoding.encoded_special_chars);
    assert!(reflection
        .canary
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric()));
}

#[tokio::test]
async fn detects_html_escaped_reflection() {
    let addr = spawn_server().await;
    let output = probe(addr, "/echo-escaped", "query", true).await;
    let reflection = &output.reflections[0];
    assert!(reflection.reflected);
    assert!(!reflection.encoding.raw_special_chars);
    assert!(reflection.encoding.encoded_special_chars);
}

#[tokio::test]
async fn reports_non_reflected_parameters() {
    let addr = spawn_server().await;
    let output = probe(addr, "/no-reflect", "query", false).await;
    let reflection = &output.reflections[0];
    assert!(!reflection.reflected);
    assert!(reflection.locations.is_empty());
    assert!(!reflection.encoding.raw_special_chars);
    assert_eq!(output.requests_sent, 1);
}

#[tokio::test]
async fn classifies_attribute_script_and_json_contexts() {
    let addr = spawn_server().await;
    let quoted = probe(addr, "/echo-attr", "query", false).await;
    assert!(quoted.reflections[0]
        .locations
        .iter()
        .any(|location| location.context == ReflectionContext::HtmlAttributeQuoted));

    let script = probe(addr, "/echo-script", "query", false).await;
    assert!(script.reflections[0]
        .locations
        .iter()
        .any(|location| location.context == ReflectionContext::ScriptString));

    let json = probe(addr, "/echo-json", "query", false).await;
    assert!(json.reflections[0]
        .locations
        .iter()
        .any(|location| location.context == ReflectionContext::JsonValue));
}

#[tokio::test]
async fn supports_form_and_json_injection_locations() {
    let addr = spawn_server().await;
    let form = probe(addr, "/echo-form", "form", false).await;
    assert!(form.reflections[0].reflected);
    assert_eq!(form.method, "POST");

    let json = probe(addr, "/echo-body-json", "json", false).await;
    assert!(json.reflections[0].reflected);
    assert_eq!(json.method, "POST");
}
