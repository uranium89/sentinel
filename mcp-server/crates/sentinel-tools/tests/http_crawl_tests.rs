//! `http_request` and `crawl_site` tool tests against a local test server.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy, SentinelError,
};
use sentinel_scope::{ScopeGuard, ScopedHttpClient};
use sentinel_tools::crawl_site::{crawl_site, CrawlParams};
use sentinel_tools::http_request::{http_request, HttpRequestParams};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn policy() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("127.0.0.1").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: vec!["/admin".to_owned()],
        rate_limit_rps: 5000.0,
        max_concurrency: 4,
        request_budget: 1000,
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

fn client_with(policy: ScopePolicy) -> ScopedHttpClient {
    let guard = Arc::new(ScopeGuard::new(policy).unwrap());
    ScopedHttpClient::new(guard).with_timeout(Duration::from_secs(5))
}

fn client() -> ScopedHttpClient {
    client_with(policy())
}

struct TestServer {
    addr: SocketAddr,
    hits: Arc<Mutex<Vec<String>>>,
}

impl TestServer {
    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn hits(&self) -> Vec<String> {
        self.hits.lock().unwrap().clone()
    }
}

async fn spawn_server() -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let recorded = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let recorded = recorded.clone();
            tokio::spawn(async move {
                let mut buf = [0_u8; 8192];
                let read = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
                recorded.lock().unwrap().push(path.clone());
                let response = route(&path, addr);
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    TestServer { addr, hits }
}

fn ok_html(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Test: yes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn ok_text(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn redirect(location: &str) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

fn route(path: &str, addr: SocketAddr) -> String {
    match path {
        "/" => ok_html(
            "<html><head><title>Home</title><link rel=\"stylesheet\" href=\"/style.css\"></head>\
             <body><a href=\"/page1\">one</a><a href=\"/admin/secret\">admin</a>\
             <a href=\"http://external.invalid/x\">ext</a>\
             <form action=\"/submit\" method=\"post\"><input name=\"q\"></form>\
             <script src=\"/app.js\"></script></body></html>",
        ),
        "/page1" => ok_html(
            "<html><head><title>Page 1</title></head><body><a href=\"/page2\">two</a>\
             <a href=\"/private/secret\">private</a></body></html>",
        ),
        "/page2" => ok_html(
            "<html><head><title>Page 2</title></head><body><a href=\"/page3\">three</a></body></html>",
        ),
        "/page3" | "/sitemap-page" | "/style.css" | "/app.js" | "/submit" | "/admin/secret"
        | "/private/secret" => ok_text("resource"),
        "/robots.txt" => ok_text("User-agent: *\nDisallow: /private\n"),
        "/sitemap.xml" => ok_text(&format!(
            "<?xml version=\"1.0\"?><urlset><url><loc>http://{addr}/sitemap-page</loc></url></urlset>"
        )),
        "/redirect-out" => redirect("http://169.254.169.254/latest/meta-data"),
        "/big" => ok_text(&"a".repeat(2 * 1024 * 1024)),
        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
    }
}

#[tokio::test]
async fn http_request_captures_status_headers_and_sanitized_body() {
    let server = spawn_server().await;
    let client = client();
    let output = http_request(
        &client,
        "session",
        HttpRequestParams {
            url: server.url("/"),
            method: None,
            headers: None,
            body: None,
            follow_redirects: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(output.status, 200);
    assert_eq!(
        output.headers.get("x-test").map(String::as_str),
        Some("yes")
    );
    assert!(output.body.body.contains("Home"));
    assert!(output.body.untrusted);
    assert!(!output.truncated);
    assert_eq!(output.audit.len(), 1);
    assert!(output.audit[0].allowed);
}

#[tokio::test]
async fn http_request_truncates_oversized_bodies() {
    let server = spawn_server().await;
    let output = http_request(
        &client(),
        "session",
        HttpRequestParams {
            url: server.url("/big"),
            method: None,
            headers: None,
            body: None,
            follow_redirects: None,
        },
    )
    .await
    .unwrap();
    assert!(output.truncated);
    assert!(output.body.body.len() <= 1024 * 1024);
}

#[tokio::test]
async fn http_request_refuses_out_of_scope_redirect() {
    let server = spawn_server().await;
    let mut redirect_policy = policy();
    redirect_policy
        .allowed_hosts
        .push(HostPattern::new("169.254.169.254").unwrap());
    let error = http_request(
        &client_with(redirect_policy),
        "session",
        HttpRequestParams {
            url: server.url("/redirect-out"),
            method: None,
            headers: None,
            body: None,
            follow_redirects: None,
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SentinelError::SsrfBlocked { .. }));
}

#[tokio::test]
async fn crawl_discovers_in_scope_links_forms_and_sitemap_without_touching_external_hosts() {
    let server = spawn_server().await;
    let output = crawl_site(
        &client(),
        "session",
        CrawlParams {
            start_url: server.url("/"),
            max_depth: Some(2),
            max_pages: Some(20),
            respect_robots: None,
            include_sitemap: None,
        },
    )
    .await
    .unwrap();

    let pages: Vec<&str> = output.pages.iter().map(|page| page.url.as_str()).collect();
    let has = |suffix: &str| pages.iter().any(|page| page.ends_with(suffix));
    assert!(has("/"), "pages: {pages:?}");
    assert!(has("/page1"), "pages: {pages:?}");
    assert!(has("/page2"), "pages: {pages:?}");
    assert!(!has("/page3"), "depth cap should stop page3: {pages:?}");
    assert!(
        output
            .forms
            .iter()
            .any(|form| form.method == "post" && form.action.ends_with("/submit") && form.in_scope),
        "forms: {:?}",
        output.forms
    );
    assert!(
        output
            .external_hosts
            .iter()
            .any(|host| host.host == "external.invalid"),
        "external: {:?}",
        output.external_hosts
    );
    assert!(output
        .sitemap_urls
        .iter()
        .any(|url| url.ends_with("/sitemap-page")));

    let hits = server.hits();
    assert!(
        !hits.iter().any(|hit| hit.starts_with("/admin")),
        "hits: {hits:?}"
    );
    assert!(
        !hits.iter().any(|hit| hit.starts_with("/private")),
        "robots.txt should block /private: {hits:?}"
    );
}

#[tokio::test]
async fn crawl_respects_max_pages() {
    let server = spawn_server().await;
    let output = crawl_site(
        &client(),
        "session",
        CrawlParams {
            start_url: server.url("/"),
            max_depth: Some(5),
            max_pages: Some(1),
            respect_robots: Some(false),
            include_sitemap: Some(false),
        },
    )
    .await
    .unwrap();
    assert_eq!(output.pages.len(), 1);
    assert!(output.truncated);
}
