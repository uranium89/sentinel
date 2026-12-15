//! CI mode integration tests against a local mock target.

use std::net::SocketAddr;
use std::path::PathBuf;

use chrono::Utc;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, HostPattern, ScopePolicy, Severity,
};
use sentinel_server::ci::{
    run_ci, CheckSettings, CiConfig, CiOptions, CrawlSettings, EXIT_PASS, EXIT_THRESHOLD,
};
use sentinel_tools::report_generate::ReportFormat;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

const SPA_SHELL: &str = "<!doctype html><html><head><title>Mock Target</title></head><body>\
    This mock application intentionally has no security headers and a long catch-all body \
    so that soft-404 calibration has a realistic fingerprint to compare against. It has \
    no links, so the crawl stays bounded to the start page and the robots/sitemap probes. \
    The page exists only to exercise the Sentinel CI pipeline end to end.</body></html>";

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
                let _ = socket.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                     Server: nginx/1.25.3\r\nSet-Cookie: session=abcdef123456; Path=/\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{SPA_SHELL}",
                    SPA_SHELL.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    addr
}

fn scope() -> ScopePolicy {
    ScopePolicy {
        allowed_hosts: vec![HostPattern::new("127.0.0.1").unwrap()],
        allowed_paths: vec!["/".to_owned()],
        excluded_paths: Vec::new(),
        rate_limit_rps: 1000.0,
        max_concurrency: 4,
        request_budget: 200,
        allow_destructive_methods: false,
        allow_loopback_for_local_benchmark: true,
        attestation: AuthorizationAttestation {
            declared_by: "ci-test".to_owned(),
            basis: AuthorizationBasis::Owner,
            reference: None,
            attested_at: Utc::now(),
        },
    }
}

fn write_config(dir: &TempDir, addr: SocketAddr) -> PathBuf {
    let config = CiConfig {
        start_url: Url::parse(&format!("http://{addr}/")).unwrap(),
        data_dir: Some(dir.path().join("data")),
        session_id: Some("ci-test".to_owned()),
        scope: scope(),
        crawl: CrawlSettings {
            max_depth: Some(1),
            max_pages: Some(5),
        },
        checks: CheckSettings::default(),
    };
    let path = dir.path().join("sentinel-ci.yaml");
    std::fs::write(&path, serde_yaml_ng::to_string(&config).unwrap()).unwrap();
    path
}

fn options(config: PathBuf, fail_on: Severity, format: ReportFormat) -> CiOptions {
    CiOptions {
        config_path: config,
        fail_on,
        format,
        out: None,
        data_dir: None,
        session_id: None,
        rules_dir: None,
    }
}

#[tokio::test]
async fn ci_passes_when_findings_are_below_threshold() {
    let addr = spawn_server().await;
    let dir = TempDir::new().unwrap();
    let config = write_config(&dir, addr);
    let report = run_ci(options(config, Severity::High, ReportFormat::Json))
        .await
        .unwrap();

    assert_eq!(report.exit_code, EXIT_PASS);
    assert!(report.findings > 0);
    assert_eq!(report.failing_findings, 0);
    assert!(report.max_severity.unwrap() < Severity::High);
    let value: Value = serde_json::from_str(&report.report).unwrap();
    assert_eq!(value["schema_version"], "1.0");
    assert!(value["findings"].as_array().unwrap().len() >= report.findings);
}

#[tokio::test]
async fn ci_fails_with_exit_two_at_threshold() {
    let addr = spawn_server().await;
    let dir = TempDir::new().unwrap();
    let config = write_config(&dir, addr);
    let report = run_ci(options(config, Severity::Medium, ReportFormat::Sarif))
        .await
        .unwrap();

    assert_eq!(report.exit_code, EXIT_THRESHOLD);
    assert!(report.failing_findings > 0);
    let sarif: Value = serde_json::from_str(&report.report).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_ne!(sarif["runs"][0]["results"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn ci_rejects_invalid_config() {
    let dir = TempDir::new().unwrap();
    let mut invalid = scope();
    invalid.allowed_hosts.clear();
    let config = CiConfig {
        start_url: Url::parse("http://127.0.0.1/").unwrap(),
        data_dir: Some(dir.path().join("data")),
        session_id: None,
        scope: invalid,
        crawl: CrawlSettings::default(),
        checks: CheckSettings::default(),
    };
    let path = dir.path().join("bad.yaml");
    std::fs::write(&path, serde_yaml_ng::to_string(&config).unwrap()).unwrap();
    let error = run_ci(options(path, Severity::High, ReportFormat::Json))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        sentinel_core::SentinelError::InvalidInput { .. }
    ));
}
