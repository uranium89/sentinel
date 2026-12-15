//! `analyze_headers`: browser-hardening and CORS review of HTTP response
//! headers.
//!
//! Header values are target-controlled and pass through
//! [`UntrustedContent`] sanitization before being echoed.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::ScopedHttpClient;
use serde::{Deserialize, Serialize};

/// Outcome of one header check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    /// Header is present and well configured.
    Pass,
    /// Header is missing or weakly configured.
    Warn,
    /// Dangerous configuration.
    Fail,
    /// Observation without a security requirement.
    Info,
}

/// One evaluated header.
#[derive(Debug, Clone, Serialize)]
pub struct HeaderCheck {
    /// Header name (`content-security-policy`, ...).
    pub header: String,
    /// Outcome.
    pub status: CheckStatus,
    /// Sanitized observed value, if any.
    pub value: Option<String>,
    /// Why this matters.
    pub detail: String,
    /// Related CWE.
    pub cwe: Option<String>,
    /// Related OWASP category.
    pub owasp: Option<String>,
}

/// Result of a header analysis.
#[derive(Debug, Clone, Serialize)]
pub struct HeaderAnalysis {
    /// URL that was fetched, when applicable.
    pub url: Option<String>,
    /// Individual checks.
    pub checks: Vec<HeaderCheck>,
    /// Counts per status.
    pub summary: BTreeMap<String, usize>,
}

/// Input for the `analyze_headers` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct AnalyzeHeadersParams {
    /// URL to fetch (mutually exclusive with `headers`).
    pub url: Option<String>,
    /// Headers to analyze directly (mutually exclusive with `url`).
    pub headers: Option<BTreeMap<String, String>>,
    /// Expected request origin, used to detect reflected CORS origins.
    pub origin: Option<String>,
}

/// Fetch `url` and analyze its response headers.
///
/// # Errors
///
/// Propagates [`SentinelError`] from the scope guard or transport.
pub async fn analyze_headers_url(
    client: &ScopedHttpClient,
    url: &str,
) -> Result<HeaderAnalysis, SentinelError> {
    let parsed = url::Url::parse(url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
    let response = client
        .execute(sentinel_scope::ScopedRequest::get(parsed.clone()))
        .await?;
    let headers = response
        .headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_ascii_lowercase(), value.to_owned()))
        })
        .fold(BTreeMap::new(), |mut map, (name, value)| {
            map.entry(name)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&value);
                })
                .or_insert(value);
            map
        });
    let mut analysis = analyze_header_map(&headers, None);
    analysis.url = Some(parsed.to_string());
    Ok(analysis)
}

/// Analyze a header map directly.
#[must_use]
pub fn analyze_header_map(
    headers: &BTreeMap<String, String>,
    origin: Option<&str>,
) -> HeaderAnalysis {
    let checks = vec![
        csp(headers),
        hsts(headers),
        simple(
            headers,
            "x-frame-options",
            CheckStatus::Warn,
            "Clickjacking protection is missing.",
            Some("CWE-1021"),
            Some("A05:2021"),
            |value| matches!(value.to_ascii_uppercase().as_str(), "DENY" | "SAMEORIGIN"),
        ),
        x_content_type_options(headers),
        referrer_policy(headers),
        simple(
            headers,
            "permissions-policy",
            CheckStatus::Info,
            "Consider restricting powerful browser features.",
            None,
            None,
            |_| true,
        ),
        simple(
            headers,
            "cross-origin-opener-policy",
            CheckStatus::Info,
            "Consider isolating the browsing context.",
            None,
            None,
            |_| true,
        ),
        simple(
            headers,
            "cross-origin-resource-policy",
            CheckStatus::Info,
            "Consider restricting cross-origin embedding.",
            None,
            None,
            |_| true,
        ),
        cors(headers, origin),
    ];
    let mut summary = BTreeMap::new();
    for check in &checks {
        let key = format!("{:?}", check.status).to_ascii_lowercase();
        *summary.entry(key).or_insert(0_usize) += 1;
    }
    HeaderAnalysis {
        url: None,
        checks,
        summary,
    }
}

fn sanitize(value: &str) -> String {
    let mut content = UntrustedContent::new("headers", "header", value);
    content.sanitize_control_chars();
    content.body
}

fn lookup<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers.get(name).map(String::as_str)
}

fn simple(
    headers: &BTreeMap<String, String>,
    name: &str,
    missing_status: CheckStatus,
    missing_detail: &str,
    cwe: Option<&str>,
    owasp: Option<&str>,
    acceptable: impl Fn(&str) -> bool,
) -> HeaderCheck {
    let value = lookup(headers, name);
    let (status, detail) = match value {
        None => (missing_status, missing_detail.to_owned()),
        Some(value) if acceptable(value) => (CheckStatus::Pass, "Configured.".to_owned()),
        Some(_) => (
            CheckStatus::Warn,
            "Value is present but not in a recommended configuration.".to_owned(),
        ),
    };
    HeaderCheck {
        header: name.to_owned(),
        status,
        value: value.map(sanitize),
        detail,
        cwe: cwe.map(ToOwned::to_owned),
        owasp: owasp.map(ToOwned::to_owned),
    }
}

fn csp(headers: &BTreeMap<String, String>) -> HeaderCheck {
    let Some(value) = lookup(headers, "content-security-policy") else {
        return HeaderCheck {
            header: "content-security-policy".to_owned(),
            status: CheckStatus::Fail,
            value: None,
            detail: "No Content-Security-Policy: XSS and data injection are unmitigated."
                .to_owned(),
            cwe: Some("CWE-693".to_owned()),
            owasp: Some("A05:2021".to_owned()),
        };
    };
    let lower = value.to_ascii_lowercase();
    let mut problems = Vec::new();
    if lower.contains("'unsafe-inline'") {
        problems.push("allows 'unsafe-inline'");
    }
    if lower.contains("'unsafe-eval'") {
        problems.push("allows 'unsafe-eval'");
    }
    if !lower.contains("default-src") && !lower.contains("script-src") {
        problems.push("has no default-src/script-src");
    }
    HeaderCheck {
        header: "content-security-policy".to_owned(),
        status: if problems.is_empty() {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        value: Some(sanitize(value)),
        detail: if problems.is_empty() {
            "Policy present.".to_owned()
        } else {
            format!("Policy is weak: {}.", problems.join(", "))
        },
        cwe: Some("CWE-693".to_owned()),
        owasp: Some("A05:2021".to_owned()),
    }
}

fn hsts(headers: &BTreeMap<String, String>) -> HeaderCheck {
    let value = lookup(headers, "strict-transport-security");
    let Some(value) = value else {
        return HeaderCheck {
            header: "strict-transport-security".to_owned(),
            status: CheckStatus::Warn,
            value: None,
            detail: "No HSTS: downgrade and cookie-hijacking attacks remain possible.".to_owned(),
            cwe: Some("CWE-319".to_owned()),
            owasp: Some("A02:2021".to_owned()),
        };
    };
    let max_age = value
        .split(';')
        .find_map(|part| part.trim().strip_prefix("max-age="))
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let (status, detail) = if max_age == 0 {
        (CheckStatus::Warn, "max-age=0 disables HSTS.".to_owned())
    } else if max_age < 15_552_000 {
        (
            CheckStatus::Warn,
            "max-age is shorter than the recommended 180 days.".to_owned(),
        )
    } else {
        (CheckStatus::Pass, "HSTS configured.".to_owned())
    };
    HeaderCheck {
        header: "strict-transport-security".to_owned(),
        status,
        value: Some(sanitize(value)),
        detail,
        cwe: Some("CWE-319".to_owned()),
        owasp: Some("A02:2021".to_owned()),
    }
}

fn x_content_type_options(headers: &BTreeMap<String, String>) -> HeaderCheck {
    let value = lookup(headers, "x-content-type-options");
    let (status, detail) = match value {
        None => (
            CheckStatus::Warn,
            "Missing nosniff: MIME sniffing can turn uploads into script.".to_owned(),
        ),
        Some(value) if value.eq_ignore_ascii_case("nosniff") => {
            (CheckStatus::Pass, "nosniff configured.".to_owned())
        }
        Some(_) => (CheckStatus::Warn, "Value should be `nosniff`.".to_owned()),
    };
    HeaderCheck {
        header: "x-content-type-options".to_owned(),
        status,
        value: value.map(sanitize),
        detail,
        cwe: Some("CWE-79".to_owned()),
        owasp: Some("A05:2021".to_owned()),
    }
}

fn referrer_policy(headers: &BTreeMap<String, String>) -> HeaderCheck {
    let value = lookup(headers, "referrer-policy");
    let (status, detail) = match value {
        None => (
            CheckStatus::Warn,
            "Missing Referrer-Policy: URLs may leak to third parties.".to_owned(),
        ),
        Some(value) => {
            let lower = value.to_ascii_lowercase();
            if lower.contains("unsafe-url") || lower.contains("no-referrer-when-downgrade") {
                (
                    CheckStatus::Warn,
                    "Policy leaks full URLs cross-origin.".to_owned(),
                )
            } else {
                (CheckStatus::Pass, "Referrer policy configured.".to_owned())
            }
        }
    };
    HeaderCheck {
        header: "referrer-policy".to_owned(),
        status,
        value: value.map(sanitize),
        detail,
        cwe: Some("CWE-200".to_owned()),
        owasp: Some("A01:2021".to_owned()),
    }
}

fn cors(headers: &BTreeMap<String, String>, origin: Option<&str>) -> HeaderCheck {
    let allow_origin = lookup(headers, "access-control-allow-origin");
    let allow_credentials = lookup(headers, "access-control-allow-credentials")
        .is_some_and(|value| value.eq_ignore_ascii_case("true"));

    let (status, detail) = match allow_origin {
        None => (CheckStatus::Pass, "No CORS policy exposed.".to_owned()),
        Some("*") if allow_credentials => (
            CheckStatus::Fail,
            "Wildcard origin with credentials is rejected by browsers but signals a dangerous intent.".to_owned(),
        ),
        Some(value) if allow_credentials && origin.is_some_and(|origin| origin == value) => (
            CheckStatus::Fail,
            "Origin is reflected while credentials are allowed.".to_owned(),
        ),
        Some("*") => (
            CheckStatus::Info,
            "Any origin may read unauthenticated responses.".to_owned(),
        ),
        Some(_) => (CheckStatus::Pass, "CORS origin is restricted.".to_owned()),
    };
    HeaderCheck {
        header: "access-control-allow-origin".to_owned(),
        status,
        value: allow_origin.map(sanitize),
        detail,
        cwe: Some("CWE-942".to_owned()),
        owasp: Some("A05:2021".to_owned()),
    }
}
