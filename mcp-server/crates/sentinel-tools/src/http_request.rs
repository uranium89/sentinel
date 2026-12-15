//! `http_request` tool: one scoped HTTP request with a captured response.
//!
//! All network access goes through [`ScopedHttpClient`]; this module never
//! constructs a `reqwest::Client` (INV-1).

use std::collections::BTreeMap;
use std::time::Instant;

use schemars::JsonSchema;
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{Method, ScopedHttpClient, ScopedRequest};
use sentinel_store::AuditEntry;
use serde::{Deserialize, Serialize};
use url::Url;

/// Default response body cap for `http_request` (1 MiB).
pub const DEFAULT_BODY_CAP: usize = 1024 * 1024;

/// Input for the `http_request` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct HttpRequestParams {
    /// Target URL.
    pub url: String,
    /// HTTP method (default `GET`).
    pub method: Option<String>,
    /// Extra request headers.
    pub headers: Option<BTreeMap<String, String>>,
    /// Body for `POST`/`PUT`/`PATCH`.
    pub body: Option<String>,
    /// Follow validated redirects (default true).
    pub follow_redirects: Option<bool>,
}

/// Result of a scoped HTTP request.
#[derive(Debug, Serialize)]
pub struct HttpRequestOutput {
    /// URL that was requested.
    pub requested_url: String,
    /// URL that produced the final response (after redirects).
    pub final_url: String,
    /// Final HTTP status code.
    pub status: u16,
    /// Response headers (repeated values joined with `, `).
    pub headers: BTreeMap<String, String>,
    /// Sanitized, explicitly untrusted body.
    pub body: UntrustedContent,
    /// Redirect targets that were validated and followed.
    pub redirects: Vec<String>,
    /// Whether the body hit the size cap.
    pub truncated: bool,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Audit records to append to the session log.
    #[serde(skip)]
    pub audit: Vec<AuditEntry>,
}

/// Execute one request through the scope guard.
///
/// # Errors
///
/// Propagates [`SentinelError`] for invalid URLs/methods/headers and for all
/// scope, SSRF, rate-limit, budget, and transport failures.
pub async fn http_request(
    client: &ScopedHttpClient,
    session_id: &str,
    params: HttpRequestParams,
) -> Result<HttpRequestOutput, SentinelError> {
    let url = Url::parse(&params.url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
    let method = match params.method.as_deref() {
        None => Method::GET,
        Some(raw) => Method::from_bytes(raw.to_ascii_uppercase().as_bytes()).map_err(|error| {
            SentinelError::invalid_input(format!("invalid method {raw:?}: {error}"))
        })?,
    };
    let client = client.clone().with_max_body_bytes(DEFAULT_BODY_CAP);
    let client = if params.follow_redirects.unwrap_or(true) {
        client
    } else {
        client.with_max_redirects(0)
    };

    let mut request = ScopedRequest::new(method.clone(), url.clone());
    for (name, value) in params.headers.unwrap_or_default() {
        request = request.with_header(&name, &value)?;
    }
    if let Some(body) = params.body {
        request = request.with_body(body.into_bytes());
    }

    let started = Instant::now();
    let response = client.execute(request).await?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in &response.headers {
        let value = sanitize(value.to_str().unwrap_or("<binary>"));
        headers
            .entry(name.as_str().to_owned())
            .and_modify(|existing| {
                existing.push_str(", ");
                existing.push_str(&value);
            })
            .or_insert(value);
    }
    let content_type = headers
        .get("content-type")
        .cloned()
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    let mut body = UntrustedContent::new(
        response.final_url.to_string(),
        content_type,
        String::from_utf8_lossy(&response.body).into_owned(),
    );
    body.truncated = response.truncated;
    body.sanitize_control_chars();

    let status = response.status.as_u16();
    let audit = AuditEntry::allowed(session_id, "http_request", method.as_str(), url.as_str())
        .with_status(status)
        .with_duration_ms(duration_ms);

    Ok(HttpRequestOutput {
        requested_url: url.to_string(),
        final_url: response.final_url.to_string(),
        status,
        headers,
        body,
        redirects: response.redirects.iter().map(ToString::to_string).collect(),
        truncated: response.truncated,
        duration_ms,
        audit: vec![audit],
    })
}

fn sanitize(value: &str) -> String {
    let mut content = UntrustedContent::new("http-request", "header", value);
    content.sanitize_control_chars();
    content.body
}
