//! Non-interactive CI mode (`sentinel-server ci`).
//!
//! Runs the bounded passive pipeline against one attested start URL, writes a
//! report, and returns a deterministic exit code:
//! `0` below threshold, `2` findings at/above `--fail-on`, `1` runtime error.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sentinel_core::{Evidence, ScopePolicy, SentinelError, Severity};
use sentinel_scope::{ScopeGuard, ScopedHttpClient};
use sentinel_store::{NewFinding, SessionStore};
use sentinel_tools::analyze_cookies::analyze_cookies_url;
use sentinel_tools::analyze_headers::{analyze_headers_url, CheckStatus};
use sentinel_tools::check_exposed_files::{check_exposed_files, CheckExposedFilesParams};
use sentinel_tools::crawl_site::{crawl_site, CrawlParams};
use sentinel_tools::fingerprint_tech::fingerprint_url;
use sentinel_tools::http_request::{http_request, HttpRequestParams};
use sentinel_tools::report_generate::{generate_report, ReportFormat, ReportParams};
use sentinel_tools::rule_pack::{evaluate_rules, load_rule_packs, TargetData};
use sentinel_tools::tls_inspect::tls_inspect;
use serde::{Deserialize, Serialize};
use url::Url;

/// Exit code when everything is below threshold.
pub const EXIT_PASS: u8 = 0;
/// Exit code when findings meet the threshold.
pub const EXIT_THRESHOLD: u8 = 2;
/// Exit code for runtime/configuration errors.
pub const EXIT_ERROR: u8 = 1;

/// CI configuration file (`sentinel-ci.yaml`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CiConfig {
    /// URL the pipeline starts from.
    pub start_url: Url,
    /// Optional session data directory.
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    /// Optional session id.
    #[serde(default)]
    pub session_id: Option<String>,
    /// Attested scope policy.
    pub scope: ScopePolicy,
    /// Crawl bounds.
    #[serde(default)]
    pub crawl: CrawlSettings,
    /// Which checks to run.
    #[serde(default)]
    pub checks: CheckSettings,
}

/// Crawl bounds.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct CrawlSettings {
    /// Maximum depth (default 2, max 5).
    pub max_depth: Option<u8>,
    /// Maximum pages (default 50).
    pub max_pages: Option<usize>,
}

/// Enabled checks (all default on).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CheckSettings {
    /// Probe exposed files.
    #[serde(default = "default_true")]
    pub exposed_files: bool,
    /// Fingerprint technologies.
    #[serde(default = "default_true")]
    pub fingerprint: bool,
    /// Inspect TLS.
    #[serde(default = "default_true")]
    pub tls: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for CheckSettings {
    fn default() -> Self {
        Self {
            exposed_files: true,
            fingerprint: true,
            tls: true,
        }
    }
}

/// Options for one CI run.
#[derive(Debug, Clone)]
pub struct CiOptions {
    /// Config file path.
    pub config_path: PathBuf,
    /// Threshold that fails the run.
    pub fail_on: Severity,
    /// Report format.
    pub format: ReportFormat,
    /// Optional report output path.
    pub out: Option<PathBuf>,
    /// Override the data directory.
    pub data_dir: Option<PathBuf>,
    /// Override the session id.
    pub session_id: Option<String>,
    /// Directory of custom YAML rule packs.
    pub rules_dir: Option<PathBuf>,
}

/// Outcome of a CI run.
#[derive(Debug)]
pub struct CiReport {
    /// Exit code to use (`0` or `2`).
    pub exit_code: u8,
    /// Total findings in the session.
    pub findings: usize,
    /// Findings at or above the threshold.
    pub failing_findings: usize,
    /// Highest severity observed.
    pub max_severity: Option<Severity>,
    /// Rendered report.
    pub report: String,
    /// Where the report was written, if `--out` was given.
    pub report_path: Option<String>,
    /// Non-fatal check failures.
    pub warnings: Vec<String>,
}

/// Load a CI config file.
///
/// # Errors
///
/// Returns [`SentinelError::Internal`] for unreadable files and
/// [`SentinelError::InvalidInput`] for malformed YAML.
pub fn load_config(path: &Path) -> Result<CiConfig, SentinelError> {
    let content = std::fs::read_to_string(path).map_err(|error| SentinelError::Internal {
        message: format!("failed to read CI config {}: {error}", path.display()),
    })?;
    serde_yaml_ng::from_str(&content).map_err(|error| {
        SentinelError::invalid_input(format!("invalid CI config {}: {error}", path.display()))
    })
}

/// Run the CI pipeline.
///
/// # Errors
///
/// Returns [`SentinelError`] for invalid config/scope, out-of-scope start
/// URLs, or failures in the mandatory crawl/report stages.
pub async fn run_ci(options: CiOptions) -> Result<CiReport, SentinelError> {
    let config = load_config(&options.config_path)?;
    config.scope.validate()?;
    let data_dir = options
        .data_dir
        .clone()
        .or_else(|| config.data_dir.clone())
        .unwrap_or_else(SessionStore::default_data_dir);
    let session_id = options
        .session_id
        .clone()
        .or_else(|| config.session_id.clone())
        .unwrap_or_else(|| "ci".to_owned());

    let mut session = SessionStore::open(&data_dir, &session_id)?;
    session.set_scope(config.scope.clone())?;
    let guard = Arc::new(ScopeGuard::new(config.scope.clone())?);
    let client = ScopedHttpClient::new(guard);
    let start = config.start_url.clone();
    let mut warnings = Vec::new();

    // 1. Bounded crawl (mandatory: scope errors abort).
    let crawl = crawl_site(
        &client,
        &session_id,
        CrawlParams {
            start_url: start.to_string(),
            max_depth: config.crawl.max_depth,
            max_pages: config.crawl.max_pages,
            respect_robots: Some(true),
            include_sitemap: Some(true),
        },
    )
    .await?;
    for entry in &crawl.audit {
        session.append_audit(entry)?;
    }

    // 2. Best-effort checks: failures become warnings, not aborts.
    collect_header_findings(&client, &start, &mut session, &mut warnings).await;
    collect_cookie_findings(&client, &start, &mut session, &mut warnings).await;
    if config.checks.tls {
        collect_tls_findings(&client, &start, &mut session, &mut warnings).await;
    }
    if config.checks.fingerprint {
        match fingerprint_url(&client, start.as_str()).await {
            Ok(_) => {}
            Err(error) => warnings.push(format!("fingerprint_tech: {error}")),
        }
    }
    if config.checks.exposed_files {
        collect_exposed_file_findings(&client, &session_id, &start, &mut session, &mut warnings)
            .await;
    }
    collect_rule_pack_findings(
        &client,
        &session_id,
        &start,
        options.rules_dir.clone(),
        &mut session,
        &mut warnings,
    )
    .await;

    // 3. Report.
    let out = options
        .out
        .map(|path| absolutize(path).to_string_lossy().into_owned());
    let output = generate_report(
        &session,
        &ReportParams {
            format: options.format,
            include_statuses: None,
            baseline_session_id: None,
            output_path: out,
        },
    )?;

    // 4. Threshold evaluation.
    let findings = session.findings();
    let failing_findings = findings
        .iter()
        .filter(|finding| finding.severity >= options.fail_on)
        .count();
    let max_severity = findings.iter().map(|finding| finding.severity).max();
    Ok(CiReport {
        exit_code: if failing_findings > 0 {
            EXIT_THRESHOLD
        } else {
            EXIT_PASS
        },
        findings: findings.len(),
        failing_findings,
        max_severity,
        report: output.content,
        report_path: output.path,
        warnings,
    })
}

fn absolutize(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        return path;
    }
    std::env::current_dir().map_or(path.clone(), |cwd| cwd.join(path))
}

async fn collect_header_findings(
    client: &ScopedHttpClient,
    start: &Url,
    session: &mut SessionStore,
    warnings: &mut Vec<String>,
) {
    match analyze_headers_url(client, start.as_str()).await {
        Ok(analysis) => {
            for check in analysis.checks {
                let severity = match check.status {
                    CheckStatus::Fail => Severity::Medium,
                    CheckStatus::Warn => Severity::Low,
                    CheckStatus::Pass | CheckStatus::Info => continue,
                };
                let mut input = NewFinding::new(
                    format!("Weak or missing {}", check.header),
                    check
                        .owasp
                        .clone()
                        .unwrap_or_else(|| "A05:2021 - Security Misconfiguration".to_owned()),
                    severity,
                );
                input.cwe = check.cwe;
                input.affected = vec![start.clone()];
                input.evidence = vec![Evidence::Http {
                    request: format!("GET {} HTTP/1.1", start.path()),
                    response: format!(
                        "{}: {}",
                        check.header,
                        check.value.unwrap_or_else(|| "<missing>".to_owned())
                    ),
                    redacted: true,
                }];
                input.description = check.detail;
                input.impact =
                    String::from("Weakens browser-side defenses against injection and framing.");
                input.remediation = format!("Configure a safe `{}` response header.", check.header);
                if let Err(error) = session.create_finding(input) {
                    warnings.push(format!("header finding: {error}"));
                }
            }
        }
        Err(error) => warnings.push(format!("analyze_headers: {error}")),
    }
}

async fn collect_cookie_findings(
    client: &ScopedHttpClient,
    start: &Url,
    session: &mut SessionStore,
    warnings: &mut Vec<String>,
) {
    match analyze_cookies_url(client, start.as_str()).await {
        Ok(cookies) => {
            for cookie in cookies {
                if cookie.issues.is_empty() {
                    continue;
                }
                let severity = if cookie
                    .issues
                    .iter()
                    .any(|issue| issue.status == CheckStatus::Fail)
                {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let mut input = NewFinding::new(
                    format!("Insecure cookie attributes: {}", cookie.name),
                    "A07:2021 - Identification and Authentication Failures",
                    severity,
                );
                input.cwe = Some("CWE-614".to_owned());
                input.affected = vec![start.clone()];
                input.description = cookie
                    .issues
                    .iter()
                    .map(|issue| issue.message.clone())
                    .collect::<Vec<_>>()
                    .join(" ");
                input.impact = String::from("Session cookies can leak or be abused.");
                input.remediation =
                    String::from("Set Secure, HttpOnly, SameSite, and a narrow scope.");
                if let Err(error) = session.create_finding(input) {
                    warnings.push(format!("cookie finding: {error}"));
                }
            }
        }
        Err(error) => warnings.push(format!("analyze_cookies: {error}")),
    }
}

async fn collect_tls_findings(
    client: &ScopedHttpClient,
    start: &Url,
    session: &mut SessionStore,
    warnings: &mut Vec<String>,
) {
    if start.scheme() != "https" {
        return;
    }
    match tls_inspect(client, start.as_str()).await {
        Ok(inspection) => {
            if inspection.weak_protocol {
                let mut input = NewFinding::new(
                    "Weak TLS protocol negotiated",
                    "A02:2021 - Cryptographic Failures",
                    Severity::Medium,
                );
                input.cwe = Some("CWE-326".to_owned());
                input.affected = vec![start.clone()];
                input.description = format!("Negotiated {}", inspection.tls_version);
                input.remediation = String::from("Require TLS 1.2 or newer.");
                if let Err(error) = session.create_finding(input) {
                    warnings.push(format!("tls finding: {error}"));
                }
            }
            if inspection.days_to_expiry < 14 {
                let mut input = NewFinding::new(
                    "TLS certificate expiring soon",
                    "A02:2021 - Cryptographic Failures",
                    Severity::Medium,
                );
                input.cwe = Some("CWE-298".to_owned());
                input.affected = vec![start.clone()];
                input.description =
                    format!("Certificate expires in {} days", inspection.days_to_expiry);
                input.remediation = String::from("Renew the certificate.");
                if let Err(error) = session.create_finding(input) {
                    warnings.push(format!("tls finding: {error}"));
                }
            }
        }
        Err(error) => warnings.push(format!("tls_inspect: {error}")),
    }
}

/// Default rule-pack directory, relative to the repository root.
#[must_use]
pub fn default_rules_dir() -> Option<PathBuf> {
    let path = PathBuf::from("mcp-server/rules/packs");
    path.is_dir().then_some(path)
}

async fn collect_rule_pack_findings(
    client: &ScopedHttpClient,
    session_id: &str,
    start: &Url,
    rules_dir: Option<PathBuf>,
    session: &mut SessionStore,
    warnings: &mut Vec<String>,
) {
    let Some(rules_dir) = rules_dir.or_else(default_rules_dir) else {
        return;
    };
    let packs = match load_rule_packs(&rules_dir) {
        Ok(packs) => packs,
        Err(error) => {
            warnings.push(format!("rule packs: {error}"));
            return;
        }
    };
    if packs.is_empty() {
        return;
    }
    let page = match http_request(
        client,
        session_id,
        HttpRequestParams {
            url: start.to_string(),
            method: None,
            headers: None,
            body: None,
            follow_redirects: None,
        },
    )
    .await
    {
        Ok(page) => page,
        Err(error) => {
            warnings.push(format!("rule pack target fetch: {error}"));
            return;
        }
    };
    let target = TargetData {
        headers: &page.headers,
        body: &page.body.body,
        page_url: start,
    };
    match evaluate_rules(Some(client), &packs, &target).await {
        Ok(matches) => {
            for rule_match in matches {
                let severity = match parse_severity(&rule_match.severity) {
                    Ok(severity) => severity,
                    Err(_) => Severity::Info,
                };
                let mut input = NewFinding::new(
                    rule_match.title.clone(),
                    rule_match
                        .owasp
                        .clone()
                        .unwrap_or_else(|| "Custom rule pack".to_owned()),
                    severity,
                );
                input.cwe.clone_from(&rule_match.cwe);
                input.affected = vec![start.clone()];
                input.description = format!(
                    "[{}:{}] {}",
                    rule_match.pack, rule_match.rule_id, rule_match.evidence
                );
                input.remediation = rule_match.remediation.clone().unwrap_or_default();
                input.references.clone_from(&rule_match.references);
                if let Err(error) = session.create_finding(input) {
                    warnings.push(format!("rule pack finding: {error}"));
                }
            }
        }
        Err(error) => warnings.push(format!("rule pack evaluation: {error}")),
    }
}

async fn collect_exposed_file_findings(
    client: &ScopedHttpClient,
    session_id: &str,
    start: &Url,
    session: &mut SessionStore,
    warnings: &mut Vec<String>,
) {
    match check_exposed_files(
        client,
        session_id,
        CheckExposedFilesParams {
            base_url: start.to_string(),
            paths: None,
            max_paths: None,
        },
    )
    .await
    {
        Ok(output) => {
            for entry in &output.audit {
                if let Err(error) = session.append_audit(entry) {
                    warnings.push(format!("audit: {error}"));
                }
            }
            for exposed in output.exposed {
                let severity = match exposed.severity.as_str() {
                    "critical" => Severity::Critical,
                    "high" => Severity::High,
                    "medium" => Severity::Medium,
                    "low" => Severity::Low,
                    _ => Severity::Info,
                };
                let mut input = NewFinding::new(
                    format!("Exposed file: {}", exposed.path),
                    "A01:2021 - Broken Access Control",
                    severity,
                );
                let target = Url::parse(&exposed.url).unwrap_or_else(|_| start.clone());
                input.affected = vec![target];
                input.description = format!("{} - {}", exposed.description, exposed.proof);
                input.impact =
                    String::from("Sensitive configuration or metadata is publicly readable.");
                input.remediation = String::from("Remove the file or restrict access at the edge.");
                if let Err(error) = session.create_finding(input) {
                    warnings.push(format!("exposed-file finding: {error}"));
                }
            }
        }
        Err(error) => warnings.push(format!("check_exposed_files: {error}")),
    }
}

/// Parse a severity name for the CLI.
///
/// # Errors
///
/// Returns [`SentinelError::InvalidInput`] for unknown names.
pub fn parse_severity(value: &str) -> Result<Severity, SentinelError> {
    match value.to_ascii_lowercase().as_str() {
        "info" => Ok(Severity::Info),
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(SentinelError::invalid_input(format!(
            "unknown severity {other:?}"
        ))),
    }
}

/// Parse a report format name for the CLI.
///
/// # Errors
///
/// Returns [`SentinelError::InvalidInput`] for unknown formats.
pub fn parse_format(value: &str) -> Result<ReportFormat, SentinelError> {
    match value.to_ascii_lowercase().as_str() {
        "markdown" | "md" => Ok(ReportFormat::Markdown),
        "json" => Ok(ReportFormat::Json),
        "html" => Ok(ReportFormat::Html),
        "sarif" => Ok(ReportFormat::Sarif),
        other => Err(SentinelError::invalid_input(format!(
            "unknown format {other:?}; use sarif, json, markdown, or html"
        ))),
    }
}
