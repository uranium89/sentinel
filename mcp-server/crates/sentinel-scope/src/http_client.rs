//! `ScopedHttpClient`: the only outbound HTTP path in Sentinel.
//!
//! It wraps a [`ScopeGuard`] and a `reqwest` client with automatic redirects
//! disabled. Every hop (initial URL and each redirect target) is re-validated
//! by the guard before it is requested, and the validated address is pinned
//! into the client resolver to defeat DNS rebinding (INV-2/INV-3).

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, LOCATION};
use reqwest::{Client, Method, StatusCode};
use sentinel_core::SentinelError;
use url::{Host, Url};

use crate::guard::{ScopeGuard, ValidatedTarget};

/// Default per-request timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default redirect hop limit.
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
/// Default maximum response body retained in memory (2 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// A request to execute through the scope guard.
#[derive(Debug, Clone)]
pub struct ScopedRequest {
    /// HTTP method (must pass the method policy).
    pub method: Method,
    /// Target URL.
    pub url: Url,
    /// Extra headers (auth headers are redacted by the caller when logged).
    pub headers: HeaderMap,
    /// Optional request body.
    pub body: Option<Vec<u8>>,
}

impl ScopedRequest {
    /// A `GET` request.
    #[must_use]
    pub fn get(url: Url) -> Self {
        Self {
            method: Method::GET,
            url,
            headers: HeaderMap::new(),
            body: None,
        }
    }

    /// A request with an explicit method.
    #[must_use]
    pub fn new(method: Method, url: Url) -> Self {
        Self {
            method,
            url,
            headers: HeaderMap::new(),
            body: None,
        }
    }

    /// Set the request body.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Add a header after validating its name and value.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::InvalidInput`] for an illegal header name or
    /// value (for example CR/LF injection).
    pub fn with_header(mut self, name: &str, value: &str) -> Result<Self, SentinelError> {
        let name = reqwest::header::HeaderName::from_bytes(name.as_bytes()).map_err(|error| {
            SentinelError::invalid_input(format!("invalid header name {name:?}: {error}"))
        })?;
        let value = reqwest::header::HeaderValue::from_str(value).map_err(|error| {
            SentinelError::invalid_input(format!("invalid value for header {name}: {error}"))
        })?;
        self.headers.insert(name, value);
        Ok(self)
    }
}

/// A response returned by [`ScopedHttpClient::execute`].
#[derive(Debug)]
pub struct ScopedResponse {
    /// Final status code.
    pub status: StatusCode,
    /// Response headers.
    pub headers: HeaderMap,
    /// Body bytes (capped at the client limit).
    pub body: Vec<u8>,
    /// Whether the body was truncated at the size cap.
    pub truncated: bool,
    /// URL that produced the final response.
    pub final_url: Url,
    /// Redirect targets visited, in order.
    pub redirects: Vec<Url>,
}

/// The only HTTP client Sentinel tools may use.
#[derive(Debug, Clone)]
pub struct ScopedHttpClient {
    guard: Arc<ScopeGuard>,
    timeout: Duration,
    max_redirects: usize,
    max_body_bytes: usize,
}

impl ScopedHttpClient {
    /// Build a client around a shared guard.
    #[must_use]
    pub fn new(guard: Arc<ScopeGuard>) -> Self {
        Self {
            guard,
            timeout: DEFAULT_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }

    /// Override the per-request timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Override the maximum response body size.
    #[must_use]
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Override the redirect hop limit (0 disables redirect following).
    #[must_use]
    pub fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    /// The scope guard enforcing every request made by this client.
    #[must_use]
    pub fn guard(&self) -> &Arc<ScopeGuard> {
        &self.guard
    }

    /// Execute a request, validating every hop.
    ///
    /// # Errors
    ///
    /// Propagates [`SentinelError`] from the guard (scope, SSRF, rate limit,
    /// budget) and maps transport failures to
    /// [`SentinelError::NetworkError`].
    pub async fn execute(&self, request: ScopedRequest) -> Result<ScopedResponse, SentinelError> {
        let _slot = self.guard.acquire_slot().await?;
        let mut url = request.url.clone();
        let mut method = request.method.clone();
        let mut redirects = Vec::new();

        for _hop in 0..=self.max_redirects {
            let target = self.guard.check_url(&url, &method).await?;
            self.guard.acquire_request().await?;

            let client = self.build_client(&target)?;
            let mut builder = client.request(method.clone(), url.clone());
            builder = builder.headers(request.headers.clone());
            if let Some(body) = &request.body {
                builder = builder.body(body.clone());
            }

            let response = builder
                .send()
                .await
                .map_err(|error| SentinelError::NetworkError {
                    message: format!("request to {url} failed: {error}"),
                })?;

            let status = response.status();
            if status.is_redirection() {
                if let Some(location) = response.headers().get(LOCATION) {
                    let location =
                        location
                            .to_str()
                            .map_err(|error| SentinelError::NetworkError {
                                message: format!("invalid Location header: {error}"),
                            })?;
                    let next = url
                        .join(location)
                        .map_err(|error| SentinelError::NetworkError {
                            message: format!("invalid redirect target {location:?}: {error}"),
                        })?;
                    redirects.push(next.clone());
                    if status == StatusCode::SEE_OTHER {
                        method = Method::GET;
                    }
                    url = next;
                    continue;
                }
            }

            let headers = response.headers().clone();
            let (body, truncated) = self.read_body(response).await?;
            return Ok(ScopedResponse {
                status,
                headers,
                body,
                truncated,
                final_url: url,
                redirects,
            });
        }

        Err(SentinelError::ScopeViolation {
            message: format!("redirect limit ({}) exceeded", self.max_redirects),
        })
    }

    fn build_client(&self, target: &ValidatedTarget) -> Result<Client, SentinelError> {
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(self.timeout)
            .user_agent(concat!("sentinel/", env!("CARGO_PKG_VERSION")));
        if let Some(Host::Domain(domain)) = target.url.host() {
            for addr in &target.resolved_addrs {
                builder = builder.resolve(domain, *addr);
            }
        }
        builder.build().map_err(|error| SentinelError::Internal {
            message: format!("failed to build HTTP client: {error}"),
        })
    }

    async fn read_body(
        &self,
        mut response: reqwest::Response,
    ) -> Result<(Vec<u8>, bool), SentinelError> {
        let mut body = Vec::new();
        let mut truncated = false;
        while let Some(chunk) =
            response
                .chunk()
                .await
                .map_err(|error| SentinelError::NetworkError {
                    message: format!("failed to read response body: {error}"),
                })?
        {
            let remaining = self.max_body_bytes.saturating_sub(body.len());
            if chunk.len() > remaining {
                body.extend_from_slice(&chunk[..remaining]);
                truncated = true;
                break;
            }
            body.extend_from_slice(&chunk);
        }
        Ok((body, truncated))
    }
}
