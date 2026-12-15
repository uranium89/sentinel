//! MCP tool surface for Sentinel.
//!
//! Network tools fail closed until `scope_define` has installed a
//! [`sentinel_scope::ScopedHttpClient`] (INV-1).

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{ErrorCode, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{tool, tool_handler, tool_router, ErrorData, Json, ServerHandler};
use schemars::JsonSchema;
use sentinel_core::{
    AuthorizationAttestation, AuthorizationBasis, Confidence, Evidence, FindingStatus, HostPattern,
    ScopePolicy, SentinelError, Severity,
};
use sentinel_scope::{Method, ScopeGuard, ScopedHttpClient};
use sentinel_store::{AuditEntry, FindingFilter, FindingUpdate, NewFinding};
use sentinel_tools::analyze_cookies::{analyze_cookies_url, analyze_set_cookies};
use sentinel_tools::analyze_headers::{analyze_header_map, analyze_headers_url};
use sentinel_tools::analyze_js::{analyze_js_content, analyze_js_url, AnalyzeJsParams};
use sentinel_tools::auth_profile::{
    auth_profile_clear, auth_profile_set, AuthProfileClearParams, AuthProfileSetParams,
};
use sentinel_tools::browser_session::{artifacts_dir, BrowserSession, BrowserSessionParams};
use sentinel_tools::check_exposed_files::{check_exposed_files, CheckExposedFilesParams};
use sentinel_tools::crawl_site::{crawl_site as crawl_site_impl, CrawlParams};
use sentinel_tools::export_issues::{export_issues, ExportIssuesParams, TrackerCredentials};
use sentinel_tools::fingerprint_tech::fingerprint_url;
use sentinel_tools::http_request::{http_request as http_request_impl, HttpRequestParams};
use sentinel_tools::ingest_api_schema::{ingest_api_schema, IngestApiSchemaParams};
use sentinel_tools::report_generate::{generate_report, ReportFormat, ReportParams};
use sentinel_tools::run_scanner::{run_scanner as run_scanner_impl, RunScannerParams};
use sentinel_tools::scan_dependencies::{scan_dependencies, ScanDependenciesParams};
use sentinel_tools::tls_inspect::tls_inspect as tls_inspect_impl;
use serde::Deserialize;
use serde_json::{json, Value};
use url::Url;

use crate::state::AppState;

/// Tool names exposed by this server (kept in sync with the `#[tool]`
/// methods below).
pub const TOOL_NAMES: &[&str] = &[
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
    "probe_reflection",
    "auth_profile_set",
    "auth_profile_clear",
    "ingest_api_schema",
    "export_issues",
];

/// Default per-host rate limit when the caller does not supply one.
const DEFAULT_RATE_LIMIT_RPS: f64 = 5.0;
/// Default concurrency cap.
const DEFAULT_MAX_CONCURRENCY: usize = 8;
/// Default session request budget.
const DEFAULT_REQUEST_BUDGET: u64 = 500;

/// Input for `scope_define`.
#[derive(Debug, Deserialize, JsonSchema)]
struct ScopeDefineParams {
    /// Hosts that may be contacted (exact, or `*.example.com`).
    allowed_hosts: Vec<String>,
    /// Path prefixes that may be requested (empty means all paths).
    allowed_paths: Option<Vec<String>>,
    /// Path prefixes that must never be requested.
    excluded_paths: Option<Vec<String>>,
    /// Per-host requests per second (default 5).
    rate_limit_rps: Option<f64>,
    /// Maximum concurrent requests (default 8).
    max_concurrency: Option<usize>,
    /// Total requests allowed in this session (default 500).
    request_budget: Option<u64>,
    /// Enable POST/PUT/PATCH (authenticated testing only).
    allow_destructive_methods: Option<bool>,
    /// Loopback override for isolated local benchmarks only.
    allow_loopback_for_local_benchmark: Option<bool>,
    /// Who attests that testing is authorized.
    declared_by: String,
    /// `owner`, `written_permission`, or `bug_bounty_program`.
    basis: String,
    /// Optional authorization reference (ticket, bounty URL).
    reference: Option<String>,
}

/// Input for `scope_check`.
#[derive(Debug, Deserialize, JsonSchema)]
struct ScopeCheckParams {
    /// Candidate URL.
    url: String,
    /// HTTP method (default GET).
    method: Option<String>,
}

/// Input for `finding_create`.
#[derive(Debug, Deserialize, JsonSchema)]
struct FindingCreateParams {
    /// Short title.
    title: String,
    /// OWASP category.
    category: String,
    /// CWE id, for example `CWE-79`.
    cwe: Option<String>,
    /// `info`, `low`, `medium`, `high`, or `critical`.
    severity: String,
    /// `low`, `medium`, or `high`.
    confidence: Option<String>,
    /// Affected URLs.
    affected: Vec<String>,
    /// Evidence objects (same shape as the Finding schema).
    evidence: Option<Vec<Value>>,
    /// What was observed.
    description: String,
    /// Why it matters.
    impact: String,
    /// Suggested fix.
    remediation: String,
    /// External references.
    references: Option<Vec<String>>,
}

/// Input for `finding_update`.
#[derive(Debug, Deserialize, JsonSchema)]
struct FindingUpdateParams {
    /// Finding id, for example `F-0001`.
    id: String,
    /// New status (`draft`, `verified`, `false_positive`, `accepted_risk`, `fixed`).
    status: Option<String>,
    /// New severity.
    severity: Option<String>,
    /// New confidence.
    confidence: Option<String>,
    /// Replacement description.
    description: Option<String>,
    /// Evidence objects to append.
    add_evidence: Option<Vec<Value>>,
}

/// Input for `finding_list`.
#[derive(Debug, Deserialize, JsonSchema)]
struct FindingListParams {
    /// Exact severity.
    severity: Option<String>,
    /// Minimum severity (inclusive).
    min_severity: Option<String>,
    /// Exact status.
    status: Option<String>,
    /// Category substring.
    category: Option<String>,
}

/// Input for `probe_reflection`.
#[derive(Debug, Deserialize, JsonSchema)]
struct ProbeReflectionToolParams {
    /// Target URL.
    url: String,
    /// HTTP method (defaults by location).
    method: Option<String>,
    /// Parameter names to probe.
    params: Vec<String>,
    /// `query`, `form`, or `json`.
    location: String,
    /// Also inspect encoding with benign punctuation.
    check_encoding: Option<bool>,
    /// Extra request headers.
    headers: Option<BTreeMap<String, String>>,
    /// Named auth profile from the in-memory auth store.
    auth_profile: Option<String>,
}

/// Input for `export_issues`.
#[derive(Debug, Deserialize, JsonSchema)]
struct ExportIssuesToolParams {
    /// `github` or `jira`.
    provider: String,
    /// `owner/repo` (GitHub) or project key (Jira).
    target: String,
    /// Specific finding ids (default: verified findings).
    finding_ids: Option<Vec<String>>,
    /// Minimum severity filter.
    min_severity: Option<String>,
    /// Preview only; defaults to true.
    dry_run: Option<bool>,
}

/// Input for `http_request`.
#[derive(Debug, Deserialize, JsonSchema)]
struct HttpRequestToolParams {
    /// Target URL.
    url: String,
    /// HTTP method (default `GET`).
    method: Option<String>,
    /// Extra request headers.
    headers: Option<BTreeMap<String, String>>,
    /// Named auth profile from the in-memory auth store.
    auth_profile: Option<String>,
    /// Request body.
    body: Option<String>,
    /// Follow validated redirects (default true).
    follow_redirects: Option<bool>,
}

/// Input for `analyze_headers`.
#[derive(Debug, Deserialize, JsonSchema)]
struct AnalyzeHeadersToolParams {
    /// URL to fetch (mutually exclusive with `headers`).
    url: Option<String>,
    /// Headers to analyze directly.
    headers: Option<BTreeMap<String, String>>,
    /// Expected request origin for reflected-CORS detection.
    origin: Option<String>,
}

/// Input for `analyze_cookies`.
#[derive(Debug, Deserialize, JsonSchema)]
struct AnalyzeCookiesToolParams {
    /// URL to fetch (mutually exclusive with `set_cookie`).
    url: Option<String>,
    /// Raw `Set-Cookie` values to analyze directly.
    set_cookie: Option<Vec<String>>,
    /// Whether the response was served over HTTPS.
    https: Option<bool>,
}

/// Input for `tls_inspect`.
#[derive(Debug, Deserialize, JsonSchema)]
struct TlsInspectToolParams {
    /// Target URL.
    url: String,
}

/// Input for `fingerprint_tech`.
#[derive(Debug, Deserialize, JsonSchema)]
struct FingerprintToolParams {
    /// Target URL.
    url: String,
}

/// Input for `report_generate`.
#[derive(Debug, Deserialize, JsonSchema)]
struct ReportGenerateToolParams {
    /// `markdown` or `json`.
    format: String,
    /// Only include findings with these statuses.
    include_statuses: Option<Vec<String>>,
    /// Baseline session id for a delta report (same data directory).
    baseline_session_id: Option<String>,
    /// Optional output path inside the session directory or workspace.
    output_path: Option<String>,
}

/// Sentinel MCP server.
#[derive(Clone)]
pub struct SentinelServer {
    state: Arc<AppState>,
    tool_router: ToolRouter<Self>,
}

impl SentinelServer {
    /// Build the server around shared state.
    #[must_use]
    pub fn new(state: Arc<AppState>) -> Self {
        Self {
            state,
            tool_router: Self::tool_router(),
        }
    }
}

#[tool_router]
impl SentinelServer {
    /// Define the attested assessment scope. Must be called before any
    /// network tool; installs the scope guard and scoped HTTP client.
    #[tool]
    async fn scope_define(
        &self,
        Parameters(params): Parameters<ScopeDefineParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.define_scope(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Check whether a URL and method are inside the attested scope. Runs DNS
    /// validation but makes no HTTP request.
    #[tool]
    async fn scope_check(
        &self,
        Parameters(params): Parameters<ScopeCheckParams>,
    ) -> Result<Json<Value>, ErrorData> {
        let Some(client) = self.state.http_client().await else {
            return Err(mcp_error(&SentinelError::ScopeViolation {
                message: "scope_define must be called before scoped tools".to_owned(),
            }));
        };
        let url = Url::parse(&params.url).map_err(|error| {
            mcp_error(&SentinelError::invalid_input(format!(
                "invalid URL: {error}"
            )))
        })?;
        let method = parse_method(params.method.as_deref()).map_err(|error| mcp_error(&error))?;
        let value = match client.guard().check_url(&url, &method).await {
            Ok(target) => json!({
                "allowed": true,
                "url": target.url.to_string(),
                "resolved": target
                    .resolved_addrs
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
            }),
            Err(error) => json!({
                "allowed": false,
                "code": error.code(),
                "reason": error.to_string(),
            }),
        };
        Ok(Json(value))
    }

    /// Create a finding in the active session. Deduplicates by fingerprint and
    /// merges affected URLs and evidence into an existing active finding.
    #[tool]
    async fn finding_create(
        &self,
        Parameters(params): Parameters<FindingCreateParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.create_finding(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Update a finding's status, severity, confidence, description, or append
    /// evidence.
    #[tool]
    async fn finding_update(
        &self,
        Parameters(params): Parameters<FindingUpdateParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.update_finding(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// List findings in the active session, optionally filtered by severity,
    /// status, or category.
    #[tool]
    async fn finding_list(
        &self,
        Parameters(params): Parameters<FindingListParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.list_findings(&params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Perform one scoped HTTP request and return status, headers, redirect
    /// chain, and a sanitized untrusted body.
    #[tool]
    async fn http_request(
        &self,
        Parameters(params): Parameters<HttpRequestToolParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_http_request(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Crawl a site within scope: bounded depth/pages, robots.txt aware,
    /// collects links, forms, and sitemap entries without ever requesting
    /// out-of-scope hosts.
    #[tool]
    async fn crawl_site(
        &self,
        Parameters(params): Parameters<CrawlParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_crawl(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Drive a headless Chromium session with scope-guarded request
    /// interception: navigate, extract rendered DOM, screenshot, list
    /// intercepted requests, or close.
    #[tool]
    async fn browser_session(
        &self,
        Parameters(params): Parameters<BrowserSessionParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_browser_session(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Run a vetted external scanner (Nuclei with safe templates, ZAP
    /// baseline) against an in-scope target with a hard timeout and no shell.
    #[tool]
    async fn run_scanner(
        &self,
        Parameters(params): Parameters<RunScannerParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_external_scanner(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Match detected JS libraries against offline OSV advisories (and
    /// optionally the live OSV API), returning CVE/GHSA ids, severity, fixed
    /// versions, and SRI hints.
    #[tool]
    async fn scan_dependencies(
        &self,
        Parameters(params): Parameters<ScanDependenciesParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_scan_dependencies(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Probe curated sensitive paths (`.git/HEAD`, `.env`, backups, specs)
    /// with soft-404 calibration and content validation; secrets are never
    /// returned raw.
    #[tool]
    async fn check_exposed_files(
        &self,
        Parameters(params): Parameters<CheckExposedFilesParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_check_exposed_files(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Statically review a JavaScript bundle: API endpoints, source maps,
    /// redacted secrets, and risky DOM sinks.
    #[tool]
    async fn analyze_js(
        &self,
        Parameters(params): Parameters<AnalyzeJsParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_analyze_js(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Export findings to GitHub Issues or Jira (dry-run by default,
    /// fingerprint-deduplicated, redacted payloads).
    #[tool]
    async fn export_issues(
        &self,
        Parameters(params): Parameters<ExportIssuesToolParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_export_issues(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Store a named auth profile in session memory. Returns header/cookie
    /// names only, never values.
    #[tool]
    async fn auth_profile_set(
        &self,
        Parameters(params): Parameters<AuthProfileSetParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_auth_profile_set(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Remove an auth profile from session memory.
    #[tool]
    async fn auth_profile_clear(
        &self,
        Parameters(params): Parameters<AuthProfileClearParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_auth_profile_clear(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Parse `OpenAPI` 3.x or `GraphQL` schemas into a normalized route
    /// inventory.
    #[tool]
    async fn ingest_api_schema(
        &self,
        Parameters(params): Parameters<IngestApiSchemaParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_ingest_api_schema(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Send harmless alphanumeric canaries into query/form/JSON parameters and
    /// classify reflection contexts and encoding (never exploit payloads).
    #[tool]
    async fn probe_reflection(
        &self,
        Parameters(params): Parameters<ProbeReflectionToolParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_probe_reflection(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Review response security headers and CORS configuration (fetches the
    /// URL, or analyzes supplied headers).
    #[tool]
    async fn analyze_headers(
        &self,
        Parameters(params): Parameters<AnalyzeHeadersToolParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_analyze_headers(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Review `Set-Cookie` attributes without ever returning cookie values.
    #[tool]
    async fn analyze_cookies(
        &self,
        Parameters(params): Parameters<AnalyzeCookiesToolParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_analyze_cookies(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Inspect TLS certificate chain, expiry, protocol version, and cipher.
    #[tool]
    async fn tls_inspect(
        &self,
        Parameters(params): Parameters<TlsInspectToolParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_tls_inspect(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Fingerprint web technologies from response headers, cookies, meta
    /// generator tags, and script URLs.
    #[tool]
    async fn fingerprint_tech(
        &self,
        Parameters(params): Parameters<FingerprintToolParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_fingerprint(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    /// Render a Markdown or JSON report from the session findings with
    /// mandatory secret/PII redaction.
    #[tool]
    async fn report_generate(
        &self,
        Parameters(params): Parameters<ReportGenerateToolParams>,
    ) -> Result<Json<Value>, ErrorData> {
        self.run_report_generate(params)
            .await
            .map(Json)
            .map_err(|error| mcp_error(&error))
    }

    async fn define_scope(&self, params: ScopeDefineParams) -> Result<Value, SentinelError> {
        let allowed_hosts = params
            .allowed_hosts
            .iter()
            .map(|host| HostPattern::new(host.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        let policy = ScopePolicy {
            allowed_hosts,
            allowed_paths: params.allowed_paths.unwrap_or_default(),
            excluded_paths: params.excluded_paths.unwrap_or_default(),
            rate_limit_rps: params.rate_limit_rps.unwrap_or(DEFAULT_RATE_LIMIT_RPS),
            max_concurrency: params.max_concurrency.unwrap_or(DEFAULT_MAX_CONCURRENCY),
            request_budget: params.request_budget.unwrap_or(DEFAULT_REQUEST_BUDGET),
            allow_destructive_methods: params.allow_destructive_methods.unwrap_or(false),
            allow_loopback_for_local_benchmark: params
                .allow_loopback_for_local_benchmark
                .unwrap_or(false),
            attestation: AuthorizationAttestation {
                declared_by: params.declared_by,
                basis: parse_basis(&params.basis)?,
                reference: params.reference,
                attested_at: Utc::now(),
            },
        };
        policy.validate()?;
        let guard = Arc::new(ScopeGuard::new(policy.clone())?);
        let client = Arc::new(ScopedHttpClient::new(guard));
        {
            let mut session = self.state.session.lock().await;
            session.set_scope(policy.clone())?;
        }
        *self.state.http.write().await = Some(client);
        Ok(json!({
            "configured": true,
            "allowed_hosts": policy.allowed_hosts.iter().map(HostPattern::as_str).collect::<Vec<_>>(),
            "rate_limit_rps": policy.rate_limit_rps,
            "max_concurrency": policy.max_concurrency,
            "request_budget": policy.request_budget,
            "allow_destructive_methods": policy.allow_destructive_methods,
        }))
    }

    async fn create_finding(&self, params: FindingCreateParams) -> Result<Value, SentinelError> {
        let mut input = NewFinding::new(
            params.title,
            params.category,
            parse_severity(&params.severity)?,
        );
        input.cwe = params.cwe;
        if let Some(confidence) = params.confidence {
            input.confidence = parse_confidence(&confidence)?;
        }
        input.affected = params
            .affected
            .iter()
            .map(|raw| {
                Url::parse(raw).map_err(|error| {
                    SentinelError::invalid_input(format!("invalid affected URL {raw:?}: {error}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        input.evidence = parse_evidence(params.evidence)?;
        input.description = params.description;
        input.impact = params.impact;
        input.remediation = params.remediation;
        input.references = params.references.unwrap_or_default();
        let finding = self.state.session.lock().await.create_finding(input)?;
        serde_json::to_value(finding).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize finding: {error}"),
        })
    }

    async fn auth_headers(
        &self,
        profile: Option<&str>,
    ) -> Result<BTreeMap<String, String>, SentinelError> {
        let Some(profile) = profile else {
            return Ok(BTreeMap::new());
        };
        let auth = self.state.auth.lock().await;
        let stored = auth.profile(profile).ok_or_else(|| {
            SentinelError::invalid_input(format!("unknown auth profile {profile:?}"))
        })?;
        let mut headers = BTreeMap::new();
        for name in stored.header_names() {
            if let Some(value) = stored.header(name) {
                headers.insert(name.to_owned(), value.to_owned());
            }
        }
        let cookies: Vec<String> = stored
            .cookie_names()
            .filter_map(|name| stored.cookie(name).map(|value| format!("{name}={value}")))
            .collect();
        if !cookies.is_empty() {
            headers.insert("Cookie".to_owned(), cookies.join("; "));
        }
        Ok(headers)
    }

    async fn require_client(&self) -> Result<Arc<ScopedHttpClient>, SentinelError> {
        self.state
            .http_client()
            .await
            .ok_or_else(|| SentinelError::ScopeViolation {
                message: "scope_define must be called before network tools".to_owned(),
            })
    }

    async fn run_export_issues(
        &self,
        params: ExportIssuesToolParams,
    ) -> Result<Value, SentinelError> {
        let dry_run = params.dry_run.unwrap_or(true);
        let findings = {
            let session = self.state.session.lock().await;
            session.findings().to_vec()
        };
        let credentials = if dry_run {
            None
        } else {
            Some(credentials_from_env(&params.provider)?)
        };
        let client = if dry_run {
            None
        } else {
            Some(sentinel_scope::ExportClient::new()?)
        };
        let report = export_issues(
            client.as_ref(),
            &findings,
            ExportIssuesParams {
                provider: params.provider,
                target: params.target,
                finding_ids: params.finding_ids,
                min_severity: params.min_severity,
                dry_run: params.dry_run,
            },
            credentials,
        )
        .await?;
        serde_json::to_value(report).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize export report: {error}"),
        })
    }

    async fn run_auth_profile_set(
        &self,
        params: AuthProfileSetParams,
    ) -> Result<Value, SentinelError> {
        let summary = {
            let mut auth = self.state.auth.lock().await;
            auth_profile_set(&mut auth, params)?
        };
        serde_json::to_value(summary).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize auth summary: {error}"),
        })
    }

    async fn run_auth_profile_clear(
        &self,
        params: AuthProfileClearParams,
    ) -> Result<Value, SentinelError> {
        let output = {
            let mut auth = self.state.auth.lock().await;
            auth_profile_clear(&mut auth, &params.profile)
        };
        serde_json::to_value(output).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize auth output: {error}"),
        })
    }

    async fn run_ingest_api_schema(
        &self,
        params: IngestApiSchemaParams,
    ) -> Result<Value, SentinelError> {
        let client = if params.url.is_some() {
            Some(self.require_client().await?)
        } else {
            None
        };
        let inventory = ingest_api_schema(client.as_deref(), params).await?;
        serde_json::to_value(inventory).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize API inventory: {error}"),
        })
    }

    async fn run_probe_reflection(
        &self,
        params: ProbeReflectionToolParams,
    ) -> Result<Value, SentinelError> {
        let client = self.require_client().await?;
        let mut headers = params.headers.unwrap_or_default();
        headers.extend(self.auth_headers(params.auth_profile.as_deref()).await?);
        let request = sentinel_tools::probe_reflection::ProbeReflectionParams {
            url: params.url,
            method: params.method,
            params: params.params,
            location: params.location,
            check_encoding: params.check_encoding,
            headers: Some(headers),
        };
        let output = sentinel_tools::probe_reflection::probe_reflection(
            &client,
            &self.state.session_id,
            request,
        )
        .await?;
        {
            let session = self.state.session.lock().await;
            for entry in &output.audit {
                session.append_audit(entry)?;
            }
        }
        serde_json::to_value(output).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize reflection output: {error}"),
        })
    }

    async fn run_http_request(
        &self,
        params: HttpRequestToolParams,
    ) -> Result<Value, SentinelError> {
        let client = self.require_client().await?;
        let mut headers = params.headers.unwrap_or_default();
        headers.extend(self.auth_headers(params.auth_profile.as_deref()).await?);
        let method = params.method.clone().unwrap_or_else(|| "GET".to_owned());
        let request_url = params.url.clone();
        let request = HttpRequestParams {
            url: params.url,
            method: params.method,
            headers: Some(headers),
            body: params.body,
            follow_redirects: params.follow_redirects,
        };
        let result = http_request_impl(&client, &self.state.session_id, request).await;
        let session = self.state.session.lock().await;
        match result {
            Ok(output) => {
                for entry in &output.audit {
                    session.append_audit(entry)?;
                }
                serde_json::to_value(output).map_err(|error| SentinelError::Internal {
                    message: format!("failed to serialize http_request output: {error}"),
                })
            }
            Err(error) => {
                let entry = AuditEntry::blocked(
                    &self.state.session_id,
                    "http_request",
                    &method,
                    &request_url,
                    error.to_string(),
                );
                session.append_audit(&entry)?;
                Err(error)
            }
        }
    }

    async fn run_crawl(&self, params: CrawlParams) -> Result<Value, SentinelError> {
        let client = self.require_client().await?;
        let start_url = params.start_url.clone();
        let result = crawl_site_impl(&client, &self.state.session_id, params).await;
        let session = self.state.session.lock().await;
        match result {
            Ok(output) => {
                for entry in &output.audit {
                    session.append_audit(entry)?;
                }
                serde_json::to_value(output).map_err(|error| SentinelError::Internal {
                    message: format!("failed to serialize crawl_site output: {error}"),
                })
            }
            Err(error) => {
                let entry = AuditEntry::blocked(
                    &self.state.session_id,
                    "crawl_site",
                    "GET",
                    &start_url,
                    error.to_string(),
                );
                session.append_audit(&entry)?;
                Err(error)
            }
        }
    }

    async fn run_report_generate(
        &self,
        params: ReportGenerateToolParams,
    ) -> Result<Value, SentinelError> {
        let format = match params.format.to_ascii_lowercase().as_str() {
            "markdown" | "md" => ReportFormat::Markdown,
            "json" => ReportFormat::Json,
            "html" => ReportFormat::Html,
            "sarif" => ReportFormat::Sarif,
            other => {
                return Err(SentinelError::invalid_input(format!(
                    "unknown report format {other:?}; use markdown or json"
                )));
            }
        };
        let session = self.state.session.lock().await;
        let output = generate_report(
            &session,
            &ReportParams {
                format,
                include_statuses: params.include_statuses,
                baseline_session_id: params.baseline_session_id,
                output_path: params.output_path,
            },
        )?;
        serde_json::to_value(output).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize report output: {error}"),
        })
    }

    async fn run_browser_session(
        &self,
        params: BrowserSessionParams,
    ) -> Result<Value, SentinelError> {
        let action = params.action.to_ascii_lowercase();
        if action == "close" {
            let mut slot = self.state.browser.lock().await;
            let closed = if let Some(session) = slot.take() {
                session.close().await?;
                true
            } else {
                false
            };
            return Ok(json!({"action": "close", "closed": closed}));
        }
        let client = self.require_client().await?;
        let guard = client.guard().clone();
        let artifacts = {
            let session = self.state.session.lock().await;
            artifacts_dir(session.root())
        };
        let mut slot = self.state.browser.lock().await;
        if slot.is_none() {
            *slot = Some(BrowserSession::launch(guard, &self.state.session_id, artifacts).await?);
        }
        let session = slot.as_mut().ok_or_else(|| SentinelError::Internal {
            message: "browser session missing after launch".to_owned(),
        })?;
        let output = match action.as_str() {
            "navigate" => {
                let url = params
                    .url
                    .as_deref()
                    .ok_or_else(|| SentinelError::invalid_input("navigate requires `url`"))?;
                session.navigate(url).await?
            }
            "extract_dom" => session.extract_dom(params.selector.as_deref()).await?,
            "screenshot" => session.screenshot().await?,
            "list_requests" => session.list_requests().await,
            other => {
                return Err(SentinelError::invalid_input(format!(
                    "unknown browser action {other:?}"
                )));
            }
        };
        let audit = session.take_audit().await;
        drop(slot);
        {
            let store = self.state.session.lock().await;
            for entry in &audit {
                store.append_audit(entry)?;
            }
        }
        serde_json::to_value(output).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize browser output: {error}"),
        })
    }

    async fn run_external_scanner(&self, params: RunScannerParams) -> Result<Value, SentinelError> {
        let client = self.require_client().await?;
        let target = params.target_url.clone();
        let result = run_scanner_impl(&client, &self.state.session_id, params).await;
        let session = self.state.session.lock().await;
        match result {
            Ok(output) => {
                for entry in &output.audit {
                    session.append_audit(entry)?;
                }
                serde_json::to_value(output).map_err(|error| SentinelError::Internal {
                    message: format!("failed to serialize scanner output: {error}"),
                })
            }
            Err(error) => {
                session.append_audit(&AuditEntry::blocked(
                    &self.state.session_id,
                    "run_scanner",
                    "SCAN",
                    &target,
                    error.to_string(),
                ))?;
                Err(error)
            }
        }
    }

    async fn run_scan_dependencies(
        &self,
        params: ScanDependenciesParams,
    ) -> Result<Value, SentinelError> {
        let osv = if params.use_live_osv.unwrap_or(false) {
            Some(sentinel_scope::OsvClient::new()?)
        } else {
            None
        };
        let output = scan_dependencies(osv.as_ref(), params).await?;
        serde_json::to_value(output).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize dependency scan: {error}"),
        })
    }

    async fn run_check_exposed_files(
        &self,
        params: CheckExposedFilesParams,
    ) -> Result<Value, SentinelError> {
        let client = self.require_client().await?;
        let output = check_exposed_files(&client, &self.state.session_id, params).await?;
        {
            let session = self.state.session.lock().await;
            for entry in &output.audit {
                session.append_audit(entry)?;
            }
        }
        serde_json::to_value(output).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize exposed-files output: {error}"),
        })
    }

    async fn run_analyze_js(&self, params: AnalyzeJsParams) -> Result<Value, SentinelError> {
        let analysis = match (&params.url, &params.content) {
            (Some(url), None) => {
                let client = self.require_client().await?;
                analyze_js_url(&client, url).await?
            }
            (None, Some(content)) => analyze_js_content(content),
            _ => {
                return Err(SentinelError::invalid_input(
                    "provide exactly one of `url` or `content`",
                ));
            }
        };
        serde_json::to_value(analysis).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize JS analysis: {error}"),
        })
    }

    async fn run_analyze_headers(
        &self,
        params: AnalyzeHeadersToolParams,
    ) -> Result<Value, SentinelError> {
        let analysis = match (&params.url, &params.headers) {
            (Some(url), None) => {
                let client = self.require_client().await?;
                analyze_headers_url(&client, url).await?
            }
            (None, Some(headers)) => analyze_header_map(headers, params.origin.as_deref()),
            _ => {
                return Err(SentinelError::invalid_input(
                    "provide exactly one of `url` or `headers`",
                ));
            }
        };
        serde_json::to_value(analysis).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize header analysis: {error}"),
        })
    }

    async fn run_analyze_cookies(
        &self,
        params: AnalyzeCookiesToolParams,
    ) -> Result<Value, SentinelError> {
        let cookies = match (&params.url, &params.set_cookie) {
            (Some(url), None) => {
                let client = self.require_client().await?;
                analyze_cookies_url(&client, url).await?
            }
            (None, Some(values)) => analyze_set_cookies(values, params.https.unwrap_or(false)),
            _ => {
                return Err(SentinelError::invalid_input(
                    "provide exactly one of `url` or `set_cookie`",
                ));
            }
        };
        Ok(json!({ "cookies": cookies }))
    }

    async fn run_tls_inspect(&self, params: TlsInspectToolParams) -> Result<Value, SentinelError> {
        let client = self.require_client().await?;
        let result = tls_inspect_impl(&client, &params.url).await;
        let session = self.state.session.lock().await;
        match &result {
            Ok(_) => {
                session.append_audit(&AuditEntry::allowed(
                    &self.state.session_id,
                    "tls_inspect",
                    "TLS",
                    &params.url,
                ))?;
            }
            Err(error) => {
                session.append_audit(&AuditEntry::blocked(
                    &self.state.session_id,
                    "tls_inspect",
                    "TLS",
                    &params.url,
                    error.to_string(),
                ))?;
            }
        }
        let inspection = result?;
        serde_json::to_value(inspection).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize TLS inspection: {error}"),
        })
    }

    async fn run_fingerprint(&self, params: FingerprintToolParams) -> Result<Value, SentinelError> {
        let client = self.require_client().await?;
        let output = fingerprint_url(&client, &params.url).await?;
        serde_json::to_value(output).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize fingerprint output: {error}"),
        })
    }

    async fn update_finding(&self, params: FindingUpdateParams) -> Result<Value, SentinelError> {
        let update = FindingUpdate {
            status: params.status.as_deref().map(parse_status).transpose()?,
            severity: params.severity.as_deref().map(parse_severity).transpose()?,
            confidence: params
                .confidence
                .as_deref()
                .map(parse_confidence)
                .transpose()?,
            add_evidence: parse_evidence(params.add_evidence)?,
            description: params.description,
        };
        let finding = self
            .state
            .session
            .lock()
            .await
            .update_finding(&params.id, update)?;
        serde_json::to_value(finding).map_err(|error| SentinelError::Internal {
            message: format!("failed to serialize finding: {error}"),
        })
    }

    async fn list_findings(&self, params: &FindingListParams) -> Result<Value, SentinelError> {
        let filter = FindingFilter {
            severity: params.severity.as_deref().map(parse_severity).transpose()?,
            min_severity: params
                .min_severity
                .as_deref()
                .map(parse_severity)
                .transpose()?,
            status: params.status.as_deref().map(parse_status).transpose()?,
            category: params.category.clone(),
        };
        let session = self.state.session.lock().await;
        let findings = session.list_findings(&filter);
        Ok(json!({
            "count": findings.len(),
            "findings": findings,
        }))
    }
}

#[allow(clippy::unused_async_trait_impl)]
#[tool_handler(router = self.tool_router)]
impl ServerHandler for SentinelServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("sentinel", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Sentinel provides scoped web security assessment tools. Call scope_define \
                 with an authorization attestation before any network tool.",
            )
    }
}

/// Build tracker credentials from environment variables.
///
/// GitHub: `GITHUB_TOKEN` or `GH_TOKEN` (optional `GITHUB_API_URL`).
/// Jira: `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`.
fn credentials_from_env(provider: &str) -> Result<TrackerCredentials, SentinelError> {
    match provider.to_ascii_lowercase().as_str() {
        "github" => {
            let token = std::env::var("GITHUB_TOKEN")
                .or_else(|_| std::env::var("GH_TOKEN"))
                .map_err(|_| {
                    SentinelError::invalid_input("GitHub export requires GITHUB_TOKEN or GH_TOKEN")
                })?;
            let api_base = std::env::var("GITHUB_API_URL")
                .ok()
                .map(|raw| Url::parse(&raw))
                .transpose()
                .map_err(|error| {
                    SentinelError::invalid_input(format!("invalid GITHUB_API_URL: {error}"))
                })?;
            Ok(TrackerCredentials::GitHub { token, api_base })
        }
        "jira" => {
            let base_url = std::env::var("JIRA_BASE_URL")
                .map_err(|_| SentinelError::invalid_input("Jira export requires JIRA_BASE_URL"))
                .and_then(|raw| {
                    Url::parse(&raw).map_err(|error| {
                        SentinelError::invalid_input(format!("invalid JIRA_BASE_URL: {error}"))
                    })
                })?;
            let email = std::env::var("JIRA_EMAIL")
                .map_err(|_| SentinelError::invalid_input("Jira export requires JIRA_EMAIL"))?;
            let token = std::env::var("JIRA_API_TOKEN")
                .map_err(|_| SentinelError::invalid_input("Jira export requires JIRA_API_TOKEN"))?;
            Ok(TrackerCredentials::Jira {
                base_url,
                email,
                token,
            })
        }
        other => Err(SentinelError::invalid_input(format!(
            "unknown provider {other:?}"
        ))),
    }
}

fn mcp_error(error: &SentinelError) -> ErrorData {
    let code = match error {
        SentinelError::ScopeViolation { .. } | SentinelError::SsrfBlocked { .. } => {
            ErrorCode::INVALID_REQUEST
        }
        SentinelError::InvalidInput { .. } => ErrorCode::INVALID_PARAMS,
        SentinelError::NotFound { .. } => ErrorCode::RESOURCE_NOT_FOUND,
        _ => ErrorCode::INTERNAL_ERROR,
    };
    ErrorData::new(code, error.to_string(), Some(error.to_mcp_error()))
}

fn parse_method(value: Option<&str>) -> Result<Method, SentinelError> {
    match value {
        None => Ok(Method::GET),
        Some(raw) => Method::from_bytes(raw.to_ascii_uppercase().as_bytes()).map_err(|error| {
            SentinelError::invalid_input(format!("invalid method {raw:?}: {error}"))
        }),
    }
}

fn parse_severity(value: &str) -> Result<Severity, SentinelError> {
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

fn parse_confidence(value: &str) -> Result<Confidence, SentinelError> {
    match value.to_ascii_lowercase().as_str() {
        "low" => Ok(Confidence::Low),
        "medium" => Ok(Confidence::Medium),
        "high" => Ok(Confidence::High),
        other => Err(SentinelError::invalid_input(format!(
            "unknown confidence {other:?}"
        ))),
    }
}

fn parse_status(value: &str) -> Result<FindingStatus, SentinelError> {
    match value.to_ascii_lowercase().as_str() {
        "draft" => Ok(FindingStatus::Draft),
        "verified" => Ok(FindingStatus::Verified),
        "false_positive" => Ok(FindingStatus::FalsePositive),
        "accepted_risk" => Ok(FindingStatus::AcceptedRisk),
        "fixed" => Ok(FindingStatus::Fixed),
        other => Err(SentinelError::invalid_input(format!(
            "unknown finding status {other:?}"
        ))),
    }
}

fn parse_basis(value: &str) -> Result<AuthorizationBasis, SentinelError> {
    match value.to_ascii_lowercase().as_str() {
        "owner" => Ok(AuthorizationBasis::Owner),
        "written_permission" => Ok(AuthorizationBasis::WrittenPermission),
        "bug_bounty_program" => Ok(AuthorizationBasis::BugBountyProgram),
        other => Err(SentinelError::invalid_input(format!(
            "unknown authorization basis {other:?}"
        ))),
    }
}

fn parse_evidence(values: Option<Vec<Value>>) -> Result<Vec<Evidence>, SentinelError> {
    values
        .unwrap_or_default()
        .into_iter()
        .map(|value| {
            serde_json::from_value(value)
                .map_err(|error| SentinelError::invalid_input(format!("invalid evidence: {error}")))
        })
        .collect()
}
