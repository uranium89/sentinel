//! Issue-tracker export tests: dry-run preview, redaction, fingerprint
//! deduplication, and GitHub/Jira creation against a local mock tracker.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use sentinel_core::{Evidence, Finding, FindingStatus, SentinelError, Severity};
use sentinel_scope::{ExportClient, ScopedHttpClient};
use sentinel_tools::export_issues::{
    export_issues, fingerprint_tag, render_body, ExportIssuesParams, TrackerCredentials,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

fn finding(id: &str, title: &str, fingerprint: &str, severity: Severity) -> Finding {
    let mut finding = Finding::draft(id, title, severity, fingerprint);
    finding.status = FindingStatus::Verified;
    finding.affected = vec![Url::parse("https://example.com/login").unwrap()];
    finding.evidence = vec![Evidence::Http {
        request: "GET /login HTTP/1.1\nAuthorization: Bearer supersecret123".to_owned(),
        response: "HTTP/1.1 200 OK\nSet-Cookie: session=cookiesecret".to_owned(),
        redacted: false,
    }];
    finding
}

fn params(provider: &str, dry_run: Option<bool>) -> ExportIssuesParams {
    ExportIssuesParams {
        provider: provider.to_owned(),
        target: if provider == "github" {
            "o/r".to_owned()
        } else {
            "SEC".to_owned()
        },
        finding_ids: None,
        min_severity: None,
        dry_run,
    }
}

async fn read_request(socket: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0_u8; 8192];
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

async fn spawn_tracker(existing_tag: String) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let recorded = recorded.clone();
            let existing_tag = existing_tag.clone();
            tokio::spawn(async move {
                let request = read_request(&mut socket).await;
                let mut lines = request.lines();
                let request_line = lines.next().unwrap_or("");
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_owned();
                let path = parts.next().unwrap_or("/").to_owned();
                recorded.lock().unwrap().push(format!("{method} {path}"));
                let (status, body) = route(&method, &path, &existing_tag);
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    (addr, requests)
}

fn route(method: &str, path: &str, existing_tag: &str) -> (&'static str, String) {
    if method == "GET" && path.starts_with("/repos/") {
        (
            "200 OK",
            format!(
                r#"[{{"number":1,"title":"old issue","body":"already reported {existing_tag}"}}]"#
            ),
        )
    } else if method == "POST" && path.starts_with("/repos/") {
        (
            "201 Created",
            r#"{"html_url":"https://tracker.local/issues/2"}"#.to_owned(),
        )
    } else if method == "GET" && path.starts_with("/rest/api/3/search") {
        (
            "200 OK",
            format!(
                r#"{{"issues":[{{"key":"SEC-1","fields":{{"summary":"old","description":"already reported {existing_tag}"}}}}]}}"#
            ),
        )
    } else if method == "POST" && path.starts_with("/rest/api/3/issue") {
        ("201 Created", r#"{"key":"SEC-2"}"#.to_owned())
    } else {
        ("404 Not Found", "{}".to_owned())
    }
}

#[tokio::test]
async fn dry_run_previews_and_redacts_without_network() {
    let findings = vec![finding(
        "F-0001",
        "Reflected XSS",
        "sha256:abc",
        Severity::High,
    )];
    let report = export_issues(None, &findings, params("github", None), None)
        .await
        .unwrap();
    assert!(report.dry_run);
    assert_eq!(report.planned, 1);
    assert_eq!(report.created, 0);
    let serialized = serde_json::to_string(&report).unwrap();
    assert!(!serialized.contains("supersecret123"));
    assert!(!serialized.contains("cookiesecret"));
    assert!(serialized.contains("[sentinel-fp:sha256:abc]"));
}

#[test]
fn rendered_body_redacts_evidence() {
    let body = render_body(&finding(
        "F-0001",
        "Reflected XSS",
        "sha256:abc",
        Severity::High,
    ));
    assert!(!body.contains("supersecret123"));
    assert!(!body.contains("cookiesecret"));
    assert!(body.contains("[sentinel-fp:sha256:abc]"));
    assert!(body.contains("### Remediation"));
}

#[tokio::test]
async fn github_export_deduplicates_by_fingerprint_and_creates_new_issues() {
    let duplicate = finding("F-0001", "Already reported", "sha256:dup", Severity::High);
    let new = finding("F-0002", "New issue", "sha256:new", Severity::Medium);
    let (addr, requests) = spawn_tracker(fingerprint_tag(&duplicate)).await;
    let client = ExportClient::new().unwrap();
    let report = export_issues(
        Some(&client),
        &[duplicate, new],
        params("github", Some(false)),
        Some(TrackerCredentials::GitHub {
            token: "test-token".to_owned(),
            api_base: Some(Url::parse(&format!("http://{addr}")).unwrap()),
        }),
    )
    .await
    .unwrap();

    assert_eq!(report.duplicates, 1);
    assert_eq!(report.created, 1);
    let created = report
        .items
        .iter()
        .find(|item| item.status == "created")
        .unwrap();
    assert_eq!(
        created.issue_url.as_deref(),
        Some("https://tracker.local/issues/2")
    );

    let requests = requests.lock().unwrap().clone();
    assert!(
        requests
            .iter()
            .any(|entry| entry.starts_with("GET /repos/o/r/issues")),
        "requests: {requests:?}"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|entry| entry.starts_with("POST /repos/o/r/issues"))
            .count(),
        1
    );
}

#[tokio::test]
async fn jira_export_creates_missing_issues() {
    let duplicate = finding("F-0001", "Already reported", "sha256:dup", Severity::High);
    let new = finding("F-0002", "New issue", "sha256:new", Severity::Medium);
    let (addr, requests) = spawn_tracker(fingerprint_tag(&duplicate)).await;
    let client = ExportClient::new().unwrap();
    let report = export_issues(
        Some(&client),
        &[duplicate, new],
        params("jira", Some(false)),
        Some(TrackerCredentials::Jira {
            base_url: Url::parse(&format!("http://{addr}/")).unwrap(),
            email: "analyst@example.com".to_owned(),
            token: "jira-token".to_owned(),
        }),
    )
    .await
    .unwrap();

    assert_eq!(report.duplicates, 1);
    assert_eq!(report.created, 1);
    let created = report
        .items
        .iter()
        .find(|item| item.status == "created")
        .unwrap();
    assert!(created
        .issue_url
        .as_deref()
        .unwrap()
        .ends_with("/browse/SEC-2"));
    let requests = requests.lock().unwrap().clone();
    assert!(requests
        .iter()
        .any(|entry| entry.starts_with("GET /rest/api/3/search")));
}

#[tokio::test]
async fn real_export_requires_credentials() {
    let findings = vec![finding("F-0001", "Issue", "sha256:a", Severity::High)];
    let error = export_issues(None, &findings, params("github", Some(false)), None)
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::InvalidInput { .. }));
}

#[tokio::test]
async fn explicit_ids_and_severity_filters_apply() {
    let low = finding("F-0001", "Low issue", "sha256:low", Severity::Low);
    let high = finding("F-0002", "High issue", "sha256:high", Severity::High);
    let findings = vec![low, high];

    let mut filtered = params("github", None);
    filtered.min_severity = Some("high".to_owned());
    let report = export_issues(None, &findings, filtered, None)
        .await
        .unwrap();
    assert_eq!(report.planned, 1);
    assert_eq!(report.items[0].finding_id, "F-0002");

    let mut explicit = params("github", None);
    explicit.finding_ids = Some(vec!["F-0001".to_owned()]);
    let report = export_issues(None, &findings, explicit, None)
        .await
        .unwrap();
    assert_eq!(report.items[0].finding_id, "F-0001");

    let mut missing = params("github", None);
    missing.finding_ids = Some(vec!["F-9999".to_owned()]);
    let error = export_issues(None, &findings, missing, None)
        .await
        .unwrap_err();
    assert!(matches!(error, SentinelError::NotFound { .. }));

    let report = export_issues(None, &findings, params("unknown", None), None).await;
    assert!(report.is_err());
}

// Ensures the helper type is exported for the server wrapper.
#[allow(dead_code)]
fn _assert_client_type(_: &ScopedHttpClient, _: &BTreeMap<String, String>) {}
