//! `analyze_js`: static review of JavaScript bundles.
//!
//! Extracts API endpoints, source-map references (and whether the map is
//! exposed), high-confidence secret patterns (returned redacted, with line
//! numbers), and risky DOM sinks. All target-derived strings are sanitized as
//! [`UntrustedContent`].

use std::collections::BTreeSet;

use regex::Regex;
use schemars::JsonSchema;
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{ScopedHttpClient, ScopedRequest};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::redact::redact_sensitive;

/// Hard cap on analyzed bundle size (2 MiB).
pub const MAX_BUNDLE_BYTES: usize = 2 * 1024 * 1024;
/// Cap on reported endpoints.
pub const MAX_ENDPOINTS: usize = 200;
/// Cap on reported secrets.
pub const MAX_SECRETS: usize = 100;
/// Cap on reported DOM sinks.
pub const MAX_SINKS: usize = 500;
/// Cap on source-map probes.
pub const MAX_SOURCE_MAPS: usize = 5;

/// Input for the `analyze_js` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct AnalyzeJsParams {
    /// URL of the JavaScript bundle (mutually exclusive with `content`).
    pub url: Option<String>,
    /// Inline JavaScript (mutually exclusive with `url`).
    pub content: Option<String>,
}

/// A discovered endpoint string.
#[derive(Debug, Clone, Serialize)]
pub struct JsEndpoint {
    /// Endpoint value (sanitized).
    pub value: String,
    /// 1-based line number.
    pub line: usize,
}

/// A `sourceMappingURL` reference.
#[derive(Debug, Clone, Serialize)]
pub struct SourceMapRef {
    /// Raw reference (sanitized).
    pub reference: String,
    /// Resolved absolute URL, when a base URL is known.
    pub resolved_url: Option<String>,
    /// Whether the map URL answered successfully (`None` when not checked).
    pub exposed: Option<bool>,
    /// 1-based line number.
    pub line: usize,
}

/// A redacted secret match.
#[derive(Debug, Clone, Serialize)]
pub struct SecretMatch {
    /// Pattern kind (`aws-access-key`, ...).
    pub kind: String,
    /// Redacted match.
    pub redacted: String,
    /// 1-based line number.
    pub line: usize,
}

/// A risky DOM sink.
#[derive(Debug, Clone, Serialize)]
pub struct DomSink {
    /// Sink name.
    pub sink: String,
    /// 1-based line number.
    pub line: usize,
}

/// Result of analyzing a bundle.
#[derive(Debug, Clone, Serialize)]
pub struct JsAnalysis {
    /// URL or `inline`.
    pub source: String,
    /// Total lines.
    pub lines: usize,
    /// API endpoints.
    pub endpoints: Vec<JsEndpoint>,
    /// Source-map references.
    pub source_maps: Vec<SourceMapRef>,
    /// Redacted secrets.
    pub secrets: Vec<SecretMatch>,
    /// DOM sinks.
    pub dom_sinks: Vec<DomSink>,
}

/// Analyze inline JavaScript.
#[must_use]
pub fn analyze_js_content(content: &str) -> JsAnalysis {
    analyze("inline", content)
}

/// Fetch a JavaScript bundle and analyze it, probing source maps for
/// exposure.
///
/// # Errors
///
/// Propagates [`SentinelError`] from the scope guard or transport.
pub async fn analyze_js_url(
    client: &ScopedHttpClient,
    url: &str,
) -> Result<JsAnalysis, SentinelError> {
    let parsed = Url::parse(url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
    let response = client.execute(ScopedRequest::get(parsed.clone())).await?;
    let body = String::from_utf8_lossy(&response.body);
    let capped: String = body.chars().take(MAX_BUNDLE_BYTES).collect();
    let mut analysis = analyze(parsed.as_str(), &capped);
    let base = response.final_url.clone();
    for source_map in &mut analysis.source_maps.iter_mut().take(MAX_SOURCE_MAPS) {
        let Ok(map_url) = base.join(&source_map.reference) else {
            continue;
        };
        source_map.resolved_url = Some(map_url.to_string());
        source_map.exposed = match client.execute(ScopedRequest::get(map_url)).await {
            Ok(response) => Some(response.status.is_success()),
            Err(_) => Some(false),
        };
    }
    Ok(analysis)
}

fn analyze(source: &str, content: &str) -> JsAnalysis {
    JsAnalysis {
        source: source.to_owned(),
        lines: content.lines().count(),
        endpoints: extract_endpoints(content),
        source_maps: extract_source_maps(content),
        secrets: extract_secrets(content),
        dom_sinks: extract_sinks(content),
    }
}

fn line_of(content: &str, offset: usize) -> usize {
    content[..offset.min(content.len())]
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count()
        + 1
}

fn sanitize(value: &str) -> String {
    let mut content = UntrustedContent::new("javascript", "extracted", value);
    content.sanitize_control_chars();
    content.body
}

fn static_regex(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

fn extract_endpoints(content: &str) -> Vec<JsEndpoint> {
    let patterns = [
        r#"["'`](/?(?:api|graphql|rest|v[0-9]+)/[A-Za-z0-9_./?=&%:\-]*)["'`]"#,
        r#"(?:fetch|axios\.(?:get|post|put|patch|delete)|\$\.ajax)\s*\(\s*["'`]([^"'`\s]+)["'`]"#,
        r#"["'`](https?://[A-Za-z0-9.\-]+/[^"'`\s]*)["'`]"#,
    ];
    let mut seen = BTreeSet::new();
    let mut endpoints = Vec::new();
    for pattern in patterns {
        let Some(regex) = static_regex(pattern) else {
            continue;
        };
        for captures in regex.captures_iter(content) {
            let matched = captures
                .get(1)
                .or_else(|| captures.get(0))
                .map(|capture| capture.as_str().trim_matches(['"', '\'', '`']))
                .unwrap_or_default();
            if matched.is_empty() || !seen.insert(matched.to_owned()) {
                continue;
            }
            endpoints.push(JsEndpoint {
                value: sanitize(matched),
                line: line_of(
                    content,
                    captures.get(0).map_or(0, |capture| capture.start()),
                ),
            });
            if endpoints.len() >= MAX_ENDPOINTS {
                return endpoints;
            }
        }
    }
    endpoints
}

fn extract_source_maps(content: &str) -> Vec<SourceMapRef> {
    let Some(regex) = static_regex(
        r"(?m)(?://[#@]\s*sourceMappingURL=(\S+)|/\*[#@]\s*sourceMappingURL=(\S+?)\s*\*/)",
    ) else {
        return Vec::new();
    };
    regex
        .captures_iter(content)
        .filter_map(|captures| {
            let reference = captures.get(1).or_else(|| captures.get(2))?;
            Some(SourceMapRef {
                reference: sanitize(reference.as_str()),
                resolved_url: None,
                exposed: None,
                line: line_of(content, reference.start()),
            })
        })
        .collect()
}

fn extract_secrets(content: &str) -> Vec<SecretMatch> {
    let patterns = [
        ("aws-access-key", r"AKIA[0-9A-Z]{16}"),
        (
            "private-key",
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        ),
        ("bearer-token", r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{16,}"),
        (
            "jwt",
            r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}",
        ),
        ("google-api-key", r"AIza[0-9A-Za-z_-]{35}"),
        (
            "generic-api-key",
            r#"(?i)(?:api[_-]?key|secret|token)["']?\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']"#,
        ),
    ];
    let mut seen = BTreeSet::new();
    let mut secrets = Vec::new();
    for (kind, pattern) in patterns {
        let Some(regex) = static_regex(pattern) else {
            continue;
        };
        for found in regex.find_iter(content) {
            let line = line_of(content, found.start());
            if !seen.insert((kind.to_owned(), line)) {
                continue;
            }
            secrets.push(SecretMatch {
                kind: kind.to_owned(),
                redacted: sanitize(&redact_sensitive(found.as_str())),
                line,
            });
            if secrets.len() >= MAX_SECRETS {
                return secrets;
            }
        }
    }
    secrets
}

fn extract_sinks(content: &str) -> Vec<DomSink> {
    let sinks = [
        "innerHTML",
        "outerHTML",
        "document.write",
        "eval(",
        "Function(",
        "dangerouslySetInnerHTML",
    ];
    let mut found = Vec::new();
    for sink in sinks {
        for (offset, _) in content.match_indices(sink) {
            found.push(DomSink {
                sink: sink.to_owned(),
                line: line_of(content, offset),
            });
            if found.len() >= MAX_SINKS {
                return found;
            }
        }
    }
    found.sort_by_key(|sink| (sink.line, sink.sink.clone()));
    found
}
