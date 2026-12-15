//! `analyze_cookies`: Set-Cookie attribute review.
//!
//! Cookie values are never returned: only a short prefix is shown, and all
//! attributes are parsed as data (INV-5).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{ScopedHttpClient, ScopedRequest};
use serde::{Deserialize, Serialize};

use crate::analyze_headers::CheckStatus;

/// One cookie issue.
#[derive(Debug, Clone, Serialize)]
pub struct CookieIssue {
    /// Severity of the issue.
    pub status: CheckStatus,
    /// What is wrong.
    pub message: String,
    /// Related CWE.
    pub cwe: Option<String>,
}

/// Sanitized summary of one cookie.
#[derive(Debug, Clone, Serialize)]
pub struct CookieAnalysis {
    /// Cookie name.
    pub name: String,
    /// Masked value (prefix only).
    pub value_preview: String,
    /// `Secure` attribute present.
    pub secure: bool,
    /// `HttpOnly` attribute present.
    pub http_only: bool,
    /// `SameSite` value.
    pub same_site: Option<String>,
    /// `Domain` attribute.
    pub domain: Option<String>,
    /// `Path` attribute.
    pub path: Option<String>,
    /// `Max-Age` attribute.
    pub max_age: Option<i64>,
    /// Issues found.
    pub issues: Vec<CookieIssue>,
}

/// Input for the `analyze_cookies` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct AnalyzeCookiesParams {
    /// URL to fetch (mutually exclusive with `set_cookie`).
    pub url: Option<String>,
    /// Raw `Set-Cookie` header values to analyze directly.
    pub set_cookie: Option<Vec<String>>,
    /// Whether the response was served over HTTPS (defaults to the URL scheme).
    pub https: Option<bool>,
}

/// Fetch `url` and analyze its `Set-Cookie` headers.
///
/// # Errors
///
/// Propagates [`SentinelError`] from the scope guard or transport.
pub async fn analyze_cookies_url(
    client: &ScopedHttpClient,
    url: &str,
) -> Result<Vec<CookieAnalysis>, SentinelError> {
    let parsed = url::Url::parse(url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
    let https = parsed.scheme() == "https";
    let response = client.execute(ScopedRequest::get(parsed)).await?;
    let values: Vec<String> = response
        .headers
        .iter()
        .filter(|(name, _)| name.as_str().eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, value)| value.to_str().ok())
        .map(ToOwned::to_owned)
        .collect();
    Ok(analyze_set_cookies(&values, https))
}

/// Analyze raw `Set-Cookie` values.
#[must_use]
pub fn analyze_set_cookies(values: &[String], https: bool) -> Vec<CookieAnalysis> {
    values
        .iter()
        .map(|value| analyze_one(value, https))
        .collect()
}

fn sanitize(value: &str) -> String {
    let mut content = UntrustedContent::new("set-cookie", "cookie-attribute", value);
    content.sanitize_control_chars();
    content.body
}

fn mask(value: &str) -> String {
    let prefix: String = value.chars().take(4).collect();
    if value.chars().count() > 4 {
        format!("{prefix}...")
    } else {
        "****".to_owned()
    }
}

fn analyze_one(raw: &str, https: bool) -> CookieAnalysis {
    let mut segments = raw.split(';');
    let pair = segments.next().unwrap_or("").trim();
    let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
    let name = sanitize(name.trim());
    let value = value.trim();

    let mut attributes: BTreeMap<String, Option<String>> = BTreeMap::new();
    for segment in segments {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        match segment.split_once('=') {
            Some((key, value)) => {
                attributes.insert(
                    key.trim().to_ascii_lowercase(),
                    Some(value.trim().to_owned()),
                );
            }
            None => {
                attributes.insert(segment.to_ascii_lowercase(), None);
            }
        }
    }

    let secure = attributes.contains_key("secure");
    let http_only = attributes.contains_key("httponly");
    let same_site = attributes
        .get("samesite")
        .cloned()
        .flatten()
        .map(|value| sanitize(&value));
    let domain = attributes
        .get("domain")
        .cloned()
        .flatten()
        .map(|value| sanitize(&value));
    let path = attributes
        .get("path")
        .cloned()
        .flatten()
        .map(|value| sanitize(&value));
    let max_age = attributes
        .get("max-age")
        .cloned()
        .flatten()
        .and_then(|value| value.parse::<i64>().ok());

    let issues = cookie_issues(
        &name,
        secure,
        http_only,
        same_site.as_deref(),
        domain.as_deref(),
        path.as_deref(),
        max_age,
        https,
    );

    CookieAnalysis {
        name,
        value_preview: mask(value),
        secure,
        http_only,
        same_site,
        domain,
        path,
        max_age,
        issues,
    }
}

#[allow(clippy::too_many_arguments)]
fn cookie_issues(
    name: &str,
    secure: bool,
    http_only: bool,
    same_site: Option<&str>,
    domain: Option<&str>,
    path: Option<&str>,
    max_age: Option<i64>,
    https: bool,
) -> Vec<CookieIssue> {
    let mut issues = Vec::new();
    if !secure {
        issues.push(CookieIssue {
            status: if https {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            message: "Cookie lacks the Secure attribute and can be sent over plaintext.".to_owned(),
            cwe: Some("CWE-614".to_owned()),
        });
    }
    if !http_only {
        issues.push(CookieIssue {
            status: CheckStatus::Warn,
            message: "Cookie lacks HttpOnly and is readable from JavaScript.".to_owned(),
            cwe: Some("CWE-1004".to_owned()),
        });
    }
    match same_site {
        None => issues.push(CookieIssue {
            status: CheckStatus::Warn,
            message: "Cookie lacks SameSite (browsers default to Lax).".to_owned(),
            cwe: Some("CWE-1275".to_owned()),
        }),
        Some("None") if !secure => issues.push(CookieIssue {
            status: CheckStatus::Fail,
            message: "SameSite=None requires Secure.".to_owned(),
            cwe: Some("CWE-1275".to_owned()),
        }),
        _ => {}
    }
    if name.starts_with("__Host-") {
        if !secure || path != Some("/") || domain.is_some() {
            issues.push(CookieIssue {
                status: CheckStatus::Fail,
                message: "__Host- cookies require Secure, Path=/, and no Domain.".to_owned(),
                cwe: Some("CWE-614".to_owned()),
            });
        }
    } else if name.starts_with("__Secure-") && !secure {
        issues.push(CookieIssue {
            status: CheckStatus::Fail,
            message: "__Secure- cookies require the Secure attribute.".to_owned(),
            cwe: Some("CWE-614".to_owned()),
        });
    }
    if let Some(domain) = domain {
        let labels = domain.trim_start_matches('.').split('.').count();
        if domain != "localhost" && labels <= 1 {
            issues.push(CookieIssue {
                status: CheckStatus::Fail,
                message:
                    "Domain is a public suffix; the cookie may be shared across unrelated sites."
                        .to_owned(),
                cwe: Some("CWE-1275".to_owned()),
            });
        } else if domain.starts_with('.') {
            issues.push(CookieIssue {
                status: CheckStatus::Info,
                message: "Cookie is shared with every subdomain of the domain.".to_owned(),
                cwe: None,
            });
        }
    }
    if path == Some("/") {
        issues.push(CookieIssue {
            status: CheckStatus::Info,
            message: "Path=/ sends the cookie to every path.".to_owned(),
            cwe: None,
        });
    }
    if max_age.is_some_and(|max_age| max_age > 31_536_000) {
        issues.push(CookieIssue {
            status: CheckStatus::Warn,
            message: "Max-Age exceeds one year.".to_owned(),
            cwe: Some("CWE-613".to_owned()),
        });
    }

    issues
}
