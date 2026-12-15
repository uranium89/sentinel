//! `export_issues`: export findings to GitHub Issues or Jira.
//!
//! Opt-in and dry-run by default. Credentials are supplied by the caller
//! (the server reads them from the environment or memory) and are never
//! logged or persisted. Every exported payload is redacted (INV-5, INV-11).

use std::fmt::Write as _;

use std::collections::BTreeMap;

use base64::Engine as _;
use schemars::JsonSchema;
use sentinel_core::{Finding, FindingStatus, SentinelError, Severity};
use sentinel_scope::{ExportClient, ExportRequest, ExportResponse, Method};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use crate::redact::redact_sensitive;

/// Cap on findings exported in one call.
pub const MAX_EXPORT_FINDINGS: usize = 50;
/// Cap on existing issues fetched for deduplication.
pub const MAX_EXISTING_ISSUES: usize = 200;

/// Input for the `export_issues` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct ExportIssuesParams {
    /// `github` or `jira`.
    pub provider: String,
    /// `owner/repo` (GitHub) or project key (Jira).
    pub target: String,
    /// Specific finding ids (default: verified findings).
    pub finding_ids: Option<Vec<String>>,
    /// Minimum severity filter (`info`..`critical`).
    pub min_severity: Option<String>,
    /// Preview only; **defaults to true**.
    pub dry_run: Option<bool>,
}

/// Credentials for the tracker. Never serialized.
#[derive(Clone)]
pub enum TrackerCredentials {
    /// GitHub token and optional API base (GitHub Enterprise).
    GitHub {
        /// Personal access token.
        token: String,
        /// API base override (defaults to `https://api.github.com`).
        api_base: Option<Url>,
    },
    /// Jira Cloud credentials.
    Jira {
        /// Jira base URL.
        base_url: Url,
        /// Account email.
        email: String,
        /// API token.
        token: String,
    },
}

impl std::fmt::Debug for TrackerCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::GitHub { api_base, .. } => f
                .debug_struct("GitHub")
                .field("token", &"<redacted>")
                .field("api_base", api_base)
                .finish(),
            Self::Jira { base_url, .. } => f
                .debug_struct("Jira")
                .field("base_url", base_url)
                .field("email", &"<redacted>")
                .field("token", &"<redacted>")
                .finish(),
        }
    }
}

/// One finding export outcome.
#[derive(Debug, Clone, Serialize)]
pub struct ExportItem {
    /// Finding id.
    pub finding_id: String,
    /// Redacted issue title.
    pub title: String,
    /// Fingerprint tag used for deduplication.
    pub fingerprint_tag: String,
    /// `planned`, `created`, `duplicate`, or `failed`.
    pub status: String,
    /// Created issue URL.
    pub issue_url: Option<String>,
    /// Failure detail (redacted).
    pub detail: Option<String>,
}

/// Result of an export call.
#[derive(Debug, Clone, Serialize)]
pub struct ExportReport {
    /// Provider.
    pub provider: String,
    /// Target repository/project.
    pub target: String,
    /// Whether this was a preview.
    pub dry_run: bool,
    /// Per-finding outcomes.
    pub items: Vec<ExportItem>,
    /// Number created.
    pub created: usize,
    /// Number already present.
    pub duplicates: usize,
    /// Number previewed.
    pub planned: usize,
    /// Number failed.
    pub failed: usize,
}

/// The deduplication tag embedded in every exported issue.
#[must_use]
pub fn fingerprint_tag(finding: &Finding) -> String {
    format!("[sentinel-fp:{}]", finding.fingerprint)
}

fn severity_of(value: &str) -> Result<Severity, SentinelError> {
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

/// Render the redacted Markdown body for a finding.
#[must_use]
pub fn render_body(finding: &Finding) -> String {
    let mut body = String::new();
    let _ = writeln!(body, "## {}", finding.title);
    let _ = writeln!(body);
    let _ = writeln!(body, "- **Severity:** {}", finding.severity.as_str());
    let _ = writeln!(body, "- **Status:** {:?}", finding.status);
    let _ = writeln!(body, "- **Confidence:** {:?}", finding.confidence);
    let _ = writeln!(body, "- **Category:** {}", finding.category);
    if let Some(cwe) = &finding.cwe {
        let _ = writeln!(body, "- **CWE:** {cwe}");
    }
    let _ = writeln!(body, "- **Affected:**");
    for url in &finding.affected {
        let _ = writeln!(body, "  - {url}");
    }
    let _ = writeln!(body, "\n### Description\n\n{}", finding.description);
    let _ = writeln!(body, "\n### Impact\n\n{}", finding.impact);
    let _ = writeln!(body, "\n### Remediation\n\n{}", finding.remediation);
    if !finding.references.is_empty() {
        let _ = writeln!(body, "\n### References\n");
        for reference in &finding.references {
            let _ = writeln!(body, "- {reference}");
        }
    }
    if !finding.evidence.is_empty() {
        let _ = writeln!(body, "\n### Evidence (redacted)\n");
        let evidence = serde_json::to_string_pretty(&finding.evidence).unwrap_or_default();
        let _ = writeln!(body, "```json\n{evidence}\n```");
    }
    let _ = writeln!(body, "\n{}", fingerprint_tag(finding));
    redact_sensitive(&body)
}

/// Select findings for export.
///
/// With explicit ids, every id must exist. Without ids, only `verified`
/// findings are exported.
///
/// # Errors
///
/// Returns [`SentinelError::NotFound`] for unknown ids and
/// [`SentinelError::InvalidInput`] for an unknown severity.
pub fn select_findings<'a>(
    findings: &'a [Finding],
    ids: Option<&[String]>,
    min_severity: Option<&str>,
) -> Result<Vec<&'a Finding>, SentinelError> {
    let minimum = min_severity.map(severity_of).transpose()?;
    let mut selected = Vec::new();
    match ids {
        Some(ids) => {
            for id in ids {
                let finding = findings
                    .iter()
                    .find(|finding| &finding.id == id)
                    .ok_or_else(|| SentinelError::NotFound {
                        message: format!("finding {id}"),
                    })?;
                selected.push(finding);
            }
        }
        None => selected.extend(
            findings
                .iter()
                .filter(|finding| finding.status == FindingStatus::Verified),
        ),
    }
    if let Some(minimum) = minimum {
        selected.retain(|finding| finding.severity >= minimum);
    }
    Ok(selected)
}

/// Export findings to a tracker.
///
/// # Errors
///
/// Returns [`SentinelError`] for invalid params, missing credentials in a real
/// run, too many findings, or tracker transport failures.
pub async fn export_issues(
    client: Option<&ExportClient>,
    findings: &[Finding],
    params: ExportIssuesParams,
    credentials: Option<TrackerCredentials>,
) -> Result<ExportReport, SentinelError> {
    let provider = validate_provider(&params.provider)?;
    let dry_run = params.dry_run.unwrap_or(true);
    let selected = select_findings(
        findings,
        params.finding_ids.as_deref(),
        params.min_severity.as_deref(),
    )?;
    if selected.len() > MAX_EXPORT_FINDINGS {
        return Err(SentinelError::invalid_input(format!(
            "at most {MAX_EXPORT_FINDINGS} findings can be exported per call"
        )));
    }

    let items = if dry_run {
        preview(&selected)
    } else {
        let client = client.ok_or_else(|| {
            SentinelError::invalid_input("export client is required when dry_run is false")
        })?;
        let credentials = credentials.ok_or_else(|| {
            SentinelError::invalid_input("credentials are required when dry_run is false")
        })?;
        export_real(client, &credentials, &provider, &params.target, &selected).await?
    };

    let count = |status: &str| items.iter().filter(|item| item.status == status).count();
    Ok(ExportReport {
        provider,
        target: params.target,
        dry_run,
        created: count("created"),
        duplicates: count("duplicate"),
        planned: count("planned"),
        failed: count("failed"),
        items,
    })
}

fn validate_provider(raw: &str) -> Result<String, SentinelError> {
    let provider = raw.to_ascii_lowercase();
    if matches!(provider.as_str(), "github" | "jira") {
        Ok(provider)
    } else {
        Err(SentinelError::invalid_input(format!(
            "unknown provider {raw:?}; use github or jira"
        )))
    }
}

fn item_for(
    finding: &Finding,
    status: &str,
    issue_url: Option<String>,
    detail: Option<String>,
) -> ExportItem {
    let title = redact_sensitive(&format!(
        "[Sentinel] {}: {}",
        finding.severity.as_str().to_ascii_uppercase(),
        finding.title
    ));
    ExportItem {
        finding_id: finding.id.clone(),
        title,
        fingerprint_tag: fingerprint_tag(finding),
        status: status.to_owned(),
        issue_url,
        detail,
    }
}

fn preview(selected: &[&Finding]) -> Vec<ExportItem> {
    selected
        .iter()
        .map(|finding| item_for(finding, "planned", None, None))
        .collect()
}

async fn export_real(
    client: &ExportClient,
    credentials: &TrackerCredentials,
    provider: &str,
    target: &str,
    selected: &[&Finding],
) -> Result<Vec<ExportItem>, SentinelError> {
    let existing = fetch_existing(client, provider, target, credentials).await?;
    let mut items = Vec::new();
    for finding in selected {
        let tag = fingerprint_tag(finding);
        if existing.iter().any(|text| text.contains(&tag)) {
            items.push(item_for(finding, "duplicate", None, None));
            continue;
        }
        let body = render_body(finding);
        let title = redact_sensitive(&format!(
            "[Sentinel] {}: {}",
            finding.severity.as_str().to_ascii_uppercase(),
            finding.title
        ));
        match create_issue(client, credentials, provider, target, &title, &body).await {
            Ok(url) => items.push(item_for(finding, "created", Some(url), None)),
            Err(error) => items.push(item_for(
                finding,
                "failed",
                None,
                Some(redact_sensitive(&error.to_string())),
            )),
        }
    }
    Ok(items)
}

fn github_base(credentials: &TrackerCredentials) -> Result<Url, SentinelError> {
    match credentials {
        TrackerCredentials::GitHub { api_base, .. } => Ok(api_base
            .clone()
            .unwrap_or_else(|| Url::parse("https://api.github.com").expect("static URL"))),
        TrackerCredentials::Jira { .. } => Err(SentinelError::invalid_input(
            "provider github requires GitHub credentials",
        )),
    }
}

fn validate_repo(target: &str) -> Result<(), SentinelError> {
    let parts: Vec<&str> = target.split('/').collect();
    let valid = parts.len() == 2
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
        });
    if valid {
        Ok(())
    } else {
        Err(SentinelError::invalid_input(format!(
            "invalid GitHub target {target:?}; expected owner/repo"
        )))
    }
}

async fn fetch_existing(
    client: &ExportClient,
    provider: &str,
    target: &str,
    credentials: &TrackerCredentials,
) -> Result<Vec<String>, SentinelError> {
    let request = match credentials {
        TrackerCredentials::GitHub { token, .. } => {
            validate_repo(target)?;
            let base = github_base(credentials)?;
            let mut url = base
                .join(&format!("/repos/{target}/issues"))
                .map_err(|error| {
                    SentinelError::invalid_input(format!("invalid GitHub API URL: {error}"))
                })?;
            url.query_pairs_mut()
                .append_pair("state", "all")
                .append_pair("per_page", "100");
            ExportRequest {
                method: Method::GET,
                url,
                headers: github_headers(token)?,
                body: None,
            }
        }
        TrackerCredentials::Jira {
            base_url,
            email,
            token,
        } => {
            let mut url = base_url.join("/rest/api/3/search").map_err(|error| {
                SentinelError::invalid_input(format!("invalid Jira URL: {error}"))
            })?;
            url.query_pairs_mut()
                .append_pair(
                    "jql",
                    &format!("project=\"{target}\" ORDER BY created DESC"),
                )
                .append_pair("maxResults", "100")
                .append_pair("fields", "summary,description");
            ExportRequest {
                method: Method::GET,
                url,
                headers: jira_headers(email, token)?,
                body: None,
            }
        }
    };
    let response = client.send(request).await?;
    ensure_success(&response, "list existing issues")?;
    let value: Value =
        serde_json::from_str(&response.body).map_err(|error| SentinelError::Internal {
            message: format!("tracker returned invalid JSON: {error}"),
        })?;
    let mut texts = Vec::new();
    match provider {
        "github" => {
            if let Some(issues) = value.as_array() {
                for issue in issues.iter().take(MAX_EXISTING_ISSUES) {
                    texts.push(issue.to_string());
                }
            }
        }
        _ => {
            if let Some(issues) = value.get("issues").and_then(Value::as_array) {
                for issue in issues.iter().take(MAX_EXISTING_ISSUES) {
                    texts.push(issue.to_string());
                }
            }
        }
    }
    Ok(texts)
}

async fn create_issue(
    client: &ExportClient,
    credentials: &TrackerCredentials,
    provider: &str,
    target: &str,
    title: &str,
    body: &str,
) -> Result<String, SentinelError> {
    let request = match credentials {
        TrackerCredentials::GitHub { token, .. } => {
            validate_repo(target)?;
            let base = github_base(credentials)?;
            ExportRequest {
                method: Method::POST,
                url: base
                    .join(&format!("/repos/{target}/issues"))
                    .map_err(|error| {
                        SentinelError::invalid_input(format!("invalid GitHub API URL: {error}"))
                    })?,
                headers: github_headers(token)?,
                body: Some(
                    json!({"title": title, "body": body, "labels": ["security", "sentinel"]})
                        .to_string()
                        .into_bytes(),
                ),
            }
        }
        TrackerCredentials::Jira {
            base_url,
            email,
            token,
        } => {
            let mut headers = jira_headers(email, token)?;
            headers.insert("content-type".to_owned(), "application/json".to_owned());
            ExportRequest {
                method: Method::POST,
                url: base_url.join("/rest/api/3/issue").map_err(|error| {
                    SentinelError::invalid_input(format!("invalid Jira URL: {error}"))
                })?,
                headers,
                body: Some(
                    json!({
                        "fields": {
                            "project": {"key": target},
                            "issuetype": {"name": "Task"},
                            "summary": title,
                            "description": adf_description(body),
                        }
                    })
                    .to_string()
                    .into_bytes(),
                ),
            }
        }
    };
    let response = client.send(request).await?;
    ensure_success(&response, "create issue")?;
    let value: Value = serde_json::from_str(&response.body).unwrap_or(Value::Null);
    let url = if provider == "github" {
        value
            .get("html_url")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    } else {
        let key = value.get("key").and_then(Value::as_str);
        let base = match credentials {
            TrackerCredentials::Jira { base_url, .. } => Some(base_url.as_str()),
            TrackerCredentials::GitHub { .. } => None,
        };
        match (base, key) {
            (Some(base), Some(key)) => Some(format!("{base}browse/{key}")),
            _ => None,
        }
    };
    Ok(url.unwrap_or_else(|| "created".to_owned()))
}

fn ensure_success(response: &ExportResponse, action: &str) -> Result<(), SentinelError> {
    if (200..300).contains(&response.status) {
        return Ok(());
    }
    let body: String = redact_sensitive(&response.body).chars().take(300).collect();
    Err(SentinelError::NetworkError {
        message: format!("failed to {action}: HTTP {}: {body}", response.status),
    })
}

fn github_headers(token: &str) -> Result<BTreeMap<String, String>, SentinelError> {
    if token.contains(['\r', '\n']) {
        return Err(SentinelError::invalid_input(
            "GitHub token contains invalid characters",
        ));
    }
    Ok(BTreeMap::from([
        ("authorization".to_owned(), format!("Bearer {token}")),
        (
            "accept".to_owned(),
            "application/vnd.github+json".to_owned(),
        ),
        ("x-github-api-version".to_owned(), "2022-11-28".to_owned()),
    ]))
}

fn jira_headers(email: &str, token: &str) -> Result<BTreeMap<String, String>, SentinelError> {
    if email.contains(['\r', '\n']) || token.contains(['\r', '\n']) {
        return Err(SentinelError::invalid_input("Jira credentials are invalid"));
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{email}:{token}"));
    Ok(BTreeMap::from([
        ("authorization".to_owned(), format!("Basic {encoded}")),
        ("accept".to_owned(), "application/json".to_owned()),
    ]))
}

fn adf_description(text: &str) -> Value {
    json!({
        "type": "doc",
        "version": 1,
        "content": [{
            "type": "paragraph",
            "content": [{"type": "text", "text": text}]
        }]
    })
}
