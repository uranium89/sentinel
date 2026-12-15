//! Client for explicitly configured, user-owned external services (issue
//! trackers). This is never used for target traffic: it only talks to the
//! tracker API the user configured, and only over HTTPS (loopback is allowed
//! for tests).
//!
//! Like [`crate::osv::OsvClient`], it lives in `sentinel-scope` so that all
//! outbound clients are constructed in one place (INV-1).

use std::collections::BTreeMap;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sentinel_core::SentinelError;
use url::Url;

/// One request to an external tracker.
#[derive(Debug, Clone)]
pub struct ExportRequest {
    /// HTTP method.
    pub method: reqwest::Method,
    /// Absolute URL.
    pub url: Url,
    /// Headers (including authorization; never logged).
    pub headers: BTreeMap<String, String>,
    /// Optional JSON body.
    pub body: Option<Vec<u8>>,
}

/// Tracker response.
#[derive(Debug, Clone)]
pub struct ExportResponse {
    /// Status code.
    pub status: u16,
    /// Response body (text).
    pub body: String,
}

/// HTTPS-only client for issue-tracker APIs.
#[derive(Debug)]
pub struct ExportClient {
    client: reqwest::Client,
}

impl ExportClient {
    /// Build the client.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Internal`] if the HTTP client cannot be built.
    pub fn new() -> Result<Self, SentinelError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("sentinel/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| SentinelError::Internal {
                message: format!("failed to build export client: {error}"),
            })?;
        Ok(Self { client })
    }

    /// Send one request.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::InvalidInput`] for non-HTTPS non-loopback
    /// destinations and [`SentinelError::NetworkError`] for transport
    /// failures.
    pub async fn send(&self, request: ExportRequest) -> Result<ExportResponse, SentinelError> {
        let loopback = request
            .url
            .host_str()
            .is_some_and(|host| matches!(host, "127.0.0.1" | "localhost" | "::1"));
        if request.url.scheme() != "https" && !loopback {
            return Err(SentinelError::invalid_input(format!(
                "export endpoint must use HTTPS, got {}",
                request.url
            )));
        }
        let mut headers = HeaderMap::new();
        for (name, value) in &request.headers {
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(|error| {
                SentinelError::invalid_input(format!("invalid header name {name:?}: {error}"))
            })?;
            let value = HeaderValue::from_str(value).map_err(|error| {
                SentinelError::invalid_input(format!("invalid header value: {error}"))
            })?;
            headers.insert(name, value);
        }
        let mut builder = self
            .client
            .request(request.method, request.url.clone())
            .headers(headers);
        if let Some(body) = request.body {
            builder = builder.body(body);
        }
        let response = builder
            .send()
            .await
            .map_err(|error| SentinelError::NetworkError {
                message: format!(
                    "export request to {} failed: {error}",
                    request.url.host_str().unwrap_or("?")
                ),
            })?;
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        Ok(ExportResponse { status, body })
    }
}
