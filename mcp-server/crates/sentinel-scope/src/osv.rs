//! Minimal OSV advisory API client.
//!
//! This is an explicit, allowlisted exception to the "no other outbound
//! clients" rule: it can only reach `https://api.osv.dev`, is used solely for
//! advisory refresh, and never sends target data (only package names,
//! ecosystems, and versions - see ADR 0004).

use std::time::Duration;

use sentinel_core::SentinelError;
use serde::{Deserialize, Serialize};
use url::Url;

/// The only host this client can contact.
pub const OSV_API_BASE: &str = "https://api.osv.dev";

/// One package query.
#[derive(Debug, Clone, Serialize)]
pub struct OsvQuery {
    /// Package identity.
    pub package: OsvPackage,
    /// Version to test.
    pub version: String,
}

/// Package identity for OSV.
#[derive(Debug, Clone, Serialize)]
pub struct OsvPackage {
    /// Package name.
    pub name: String,
    /// Ecosystem (`npm`).
    pub ecosystem: String,
}

/// One vulnerability returned by OSV.
#[derive(Debug, Clone, Deserialize)]
pub struct OsvVuln {
    /// OSV id.
    pub id: String,
    /// CVE/GHSA aliases.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Summary text.
    #[serde(default)]
    pub summary: Option<String>,
    /// References.
    #[serde(default)]
    pub references: Vec<OsvReference>,
}

/// A reference attached to an OSV record.
#[derive(Debug, Clone, Deserialize)]
pub struct OsvReference {
    /// Reference type (`ADVISORY`, `FIX`, ...).
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    /// Absolute URL.
    pub url: String,
}

#[derive(Debug, Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<QueryResult>,
}

#[derive(Debug, Deserialize)]
struct QueryResult {
    #[serde(default)]
    vulns: Vec<OsvVuln>,
}

/// Allowlisted client for `api.osv.dev`.
pub struct OsvClient {
    client: reqwest::Client,
    base: Url,
}

impl std::fmt::Debug for OsvClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsvClient")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl OsvClient {
    /// Build the client.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::Internal`] if the HTTP client cannot be built.
    pub fn new() -> Result<Self, SentinelError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent(concat!("sentinel/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| SentinelError::Internal {
                message: format!("failed to build OSV client: {error}"),
            })?;
        let base = Url::parse(OSV_API_BASE).map_err(|error| SentinelError::Internal {
            message: format!("invalid OSV base URL: {error}"),
        })?;
        Ok(Self { client, base })
    }

    /// Query OSV for a batch of packages.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::NetworkError`] for transport or API failures
    /// and [`SentinelError::Internal`] for unparsable responses.
    pub async fn query_batch(
        &self,
        queries: Vec<OsvQuery>,
    ) -> Result<Vec<Vec<OsvVuln>>, SentinelError> {
        let url = self
            .base
            .join("/v1/querybatch")
            .map_err(|error| SentinelError::Internal {
                message: format!("invalid OSV query URL: {error}"),
            })?;
        let response = self
            .client
            .post(url)
            .json(&serde_json::json!({ "queries": queries }))
            .send()
            .await
            .map_err(|error| SentinelError::NetworkError {
                message: format!("OSV API request failed: {error}"),
            })?;
        if !response.status().is_success() {
            return Err(SentinelError::NetworkError {
                message: format!("OSV API returned {}", response.status()),
            });
        }
        let parsed: BatchResponse =
            response
                .json()
                .await
                .map_err(|error| SentinelError::Internal {
                    message: format!("failed to parse OSV response: {error}"),
                })?;
        Ok(parsed
            .results
            .into_iter()
            .map(|result| result.vulns)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::{OsvClient, OsvPackage, OsvQuery, OSV_API_BASE};

    #[test]
    fn base_url_is_fixed() {
        let client = OsvClient::new().unwrap();
        assert_eq!(client.base.as_str(), format!("{OSV_API_BASE}/"));
    }

    #[test]
    fn queries_serialize_to_osv_shape() {
        let query = OsvQuery {
            package: OsvPackage {
                name: "jquery".to_owned(),
                ecosystem: "npm".to_owned(),
            },
            version: "3.4.1".to_owned(),
        };
        let value = serde_json::to_value(&query).unwrap();
        assert_eq!(value["package"]["name"], "jquery");
        assert_eq!(value["package"]["ecosystem"], "npm");
        assert_eq!(value["version"], "3.4.1");
    }
}
