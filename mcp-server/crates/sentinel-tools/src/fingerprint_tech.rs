//! `fingerprint_tech`: declarative technology fingerprinting.
//!
//! Signatures live in `mcp-server/rules/tech-signatures.yaml` and are
//! embedded into the binary so the plugin works from any working directory.

use std::collections::BTreeMap;

use regex::Regex;
use schemars::JsonSchema;
use scraper::{Html, Selector};
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{ScopedHttpClient, ScopedRequest};
use serde::{Deserialize, Serialize};
use url::Url;

/// Embedded default signature database.
pub const DEFAULT_SIGNATURES: &str = include_str!("../../../rules/tech-signatures.yaml");

/// Root of the signature YAML file.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TechSignatureFile {
    /// All signatures.
    pub signatures: Vec<TechSignature>,
}

/// One technology signature.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TechSignature {
    /// Display name.
    pub name: String,
    /// Category (`web-server`, `cms`, ...).
    pub category: String,
    /// Match rules; any match detects the technology.
    pub matches: Vec<TechMatch>,
}

/// One match rule.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum TechMatch {
    /// Match a response header value.
    Header {
        /// Lowercase header name.
        header: String,
        /// Regex; an optional `version` capture group is extracted.
        pattern: String,
    },
    /// Match a cookie name.
    CookieName {
        /// Regex.
        pattern: String,
    },
    /// Match a `<meta name="generator">` value.
    MetaGenerator {
        /// Regex.
        pattern: String,
    },
    /// Match a script `src` URL.
    ScriptUrl {
        /// Regex.
        pattern: String,
    },
}

/// One detected technology.
#[derive(Debug, Clone, Serialize)]
pub struct TechDetection {
    /// Technology name.
    pub name: String,
    /// Category.
    pub category: String,
    /// Extracted version, when the signature captured one.
    pub version: Option<String>,
    /// `high` with a version, `medium` otherwise.
    pub confidence: String,
    /// What matched (sanitized).
    pub evidence: String,
}

/// Output of the `fingerprint_tech` tool.
#[derive(Debug, Clone, Serialize)]
pub struct FingerprintOutput {
    /// Fetched URL.
    pub url: String,
    /// Detected technologies.
    pub detections: Vec<TechDetection>,
}

/// Input for the `fingerprint_tech` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct FingerprintParams {
    /// Target URL.
    pub url: String,
}

/// Parse a signature YAML document.
///
/// # Errors
///
/// Returns [`SentinelError::InvalidInput`] for malformed YAML.
pub fn load_signatures(yaml: &str) -> Result<TechSignatureFile, SentinelError> {
    serde_yaml_ng::from_str(yaml)
        .map_err(|error| SentinelError::invalid_input(format!("invalid signature file: {error}")))
}

/// Match signatures against already-fetched data.
#[must_use]
pub fn detect(
    signatures: &TechSignatureFile,
    headers: &BTreeMap<String, String>,
    set_cookies: &[String],
    html: &str,
) -> Vec<TechDetection> {
    let generator = meta_generator(html);
    let script_urls = script_urls(html);
    let cookie_names: Vec<&str> = set_cookies
        .iter()
        .filter_map(|raw| raw.split('=').next())
        .map(str::trim)
        .collect();

    let mut detections: BTreeMap<String, TechDetection> = BTreeMap::new();
    for signature in &signatures.signatures {
        for rule in &signature.matches {
            let Ok(regex) = Regex::new(match_pattern(rule)) else {
                continue;
            };
            for (subject, evidence) in subjects(
                rule,
                headers,
                &cookie_names,
                generator.as_deref(),
                &script_urls,
            ) {
                let Some(captures) = regex.captures(&subject) else {
                    continue;
                };
                let version = captures
                    .name("version")
                    .map(|capture| sanitize(capture.as_str()));
                let confidence = if version.is_some() { "high" } else { "medium" };
                let candidate = TechDetection {
                    name: signature.name.clone(),
                    category: signature.category.clone(),
                    version,
                    confidence: confidence.to_owned(),
                    evidence: sanitize(&evidence),
                };
                detections
                    .entry(signature.name.clone())
                    .and_modify(|existing| {
                        if existing.version.is_none() {
                            existing.version.clone_from(&candidate.version);
                        }
                    })
                    .or_insert(candidate);
            }
        }
    }
    detections.into_values().collect()
}

/// Fetch `url` and fingerprint it.
///
/// # Errors
///
/// Propagates [`SentinelError`] from the scope guard or transport.
pub async fn fingerprint_url(
    client: &ScopedHttpClient,
    url: &str,
) -> Result<FingerprintOutput, SentinelError> {
    let parsed = Url::parse(url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
    let signatures = load_signatures(DEFAULT_SIGNATURES)?;
    let response = client.execute(ScopedRequest::get(parsed.clone())).await?;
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
    let set_cookies: Vec<String> = response
        .headers
        .iter()
        .filter(|(name, _)| name.as_str().eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, value)| value.to_str().ok())
        .map(ToOwned::to_owned)
        .collect();
    let html = String::from_utf8_lossy(&response.body).into_owned();
    Ok(FingerprintOutput {
        url: parsed.to_string(),
        detections: detect(&signatures, &headers, &set_cookies, &html),
    })
}

fn match_pattern(rule: &TechMatch) -> &str {
    match rule {
        TechMatch::Header { pattern, .. }
        | TechMatch::CookieName { pattern }
        | TechMatch::MetaGenerator { pattern }
        | TechMatch::ScriptUrl { pattern } => pattern,
    }
}

fn subjects<'a>(
    rule: &TechMatch,
    headers: &'a BTreeMap<String, String>,
    cookie_names: &'a [&'a str],
    generator: Option<&'a str>,
    script_urls: &'a [String],
) -> Vec<(String, String)> {
    match rule {
        TechMatch::Header { header, .. } => headers
            .get(&header.to_ascii_lowercase())
            .map(|value| vec![(value.clone(), format!("header {header}: {value}"))])
            .unwrap_or_default(),
        TechMatch::CookieName { .. } => cookie_names
            .iter()
            .map(|name| ((*name).to_owned(), format!("cookie {name}")))
            .collect(),
        TechMatch::MetaGenerator { .. } => generator
            .map(|value| vec![(value.to_owned(), format!("meta generator: {value}"))])
            .unwrap_or_default(),
        TechMatch::ScriptUrl { .. } => script_urls
            .iter()
            .map(|url| (url.clone(), format!("script: {url}")))
            .collect(),
    }
}

fn meta_generator(html: &str) -> Option<String> {
    let document = Html::parse_document(html);
    let selector = Selector::parse("meta[name=generator]").ok()?;
    document
        .select(&selector)
        .next()?
        .value()
        .attr("content")
        .map(ToOwned::to_owned)
}

fn script_urls(html: &str) -> Vec<String> {
    let document = Html::parse_document(html);
    let Ok(selector) = Selector::parse("script[src]") else {
        return Vec::new();
    };
    document
        .select(&selector)
        .filter_map(|element| element.value().attr("src").map(ToOwned::to_owned))
        .collect()
}

fn sanitize(value: &str) -> String {
    let mut content = UntrustedContent::new("fingerprint", "banner", value);
    content.sanitize_control_chars();
    content.body
}
