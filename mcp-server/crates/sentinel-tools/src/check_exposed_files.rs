//! `check_exposed_files`: probe curated sensitive paths with soft-404
//! calibration and content-signature validation.
//!
//! Only proof-of-existence is returned: key names or a redacted snippet, never
//! a raw secret (INV-5). Every probe goes through [`ScopedHttpClient`].

use std::fmt::Write as _;
use std::time::Instant;

use regex::Regex;
use schemars::JsonSchema;
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{ScopedHttpClient, ScopedRequest};
use sentinel_store::AuditEntry;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::redact::redact_sensitive;

/// Embedded path rule list.
pub const DEFAULT_RULES: &str = include_str!("../../../rules/exposed-files.yaml");

/// Default cap on probed paths.
pub const DEFAULT_MAX_PATHS: usize = 25;

/// One curated path rule.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExposedFileRule {
    /// Relative path to probe.
    pub path: String,
    /// Human description.
    #[serde(default)]
    pub description: String,
    /// Severity when exposed (`info`/`low`/`medium`/`high`/`critical`).
    pub severity: String,
    /// Body validator.
    pub validate: Validator,
}

/// Body validation for a probed path. All configured checks must pass.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Validator {
    /// Body contains this literal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<String>,
    /// Body matches this regex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    /// Body contains these (escaped) magic bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub magic: Option<String>,
}

impl Validator {
    /// Whether the body satisfies every configured check.
    #[must_use]
    pub fn matches(&self, text: &str, bytes: &[u8]) -> bool {
        if self.contains.is_none() && self.regex.is_none() && self.magic.is_none() {
            return false;
        }
        if let Some(needle) = &self.contains {
            if !text.contains(needle.as_str()) {
                return false;
            }
        }
        if let Some(pattern) = &self.regex {
            if !Regex::new(pattern).is_ok_and(|regex| regex.is_match(text)) {
                return false;
            }
        }
        if let Some(magic) = &self.magic {
            let magic = unescape(magic);
            let magic_text = String::from_utf8_lossy(&magic);
            if !bytes
                .windows(magic.len())
                .any(|window| window == magic.as_slice())
                && !text.contains(magic_text.as_ref())
            {
                return false;
            }
        }
        true
    }
}

/// Root of the YAML rule file.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExposedFileRules {
    /// All rules.
    pub rules: Vec<ExposedFileRule>,
}

/// Soft-404 baseline captured from a random nonexistent path.
#[derive(Debug, Clone, Serialize)]
pub struct Soft404Baseline {
    /// Status of the nonexistent path.
    pub status: u16,
    /// Body length of the nonexistent path.
    pub content_length: usize,
    /// SHA-256 of the nonexistent body.
    pub body_sha256: String,
}

/// A confirmed exposed file.
#[derive(Debug, Clone, Serialize)]
pub struct ExposedFile {
    /// Probed path.
    pub path: String,
    /// Full URL.
    pub url: String,
    /// HTTP status.
    pub status: u16,
    /// Rule severity.
    pub severity: String,
    /// Rule description.
    pub description: String,
    /// Redacted proof (key names / masked snippet), never raw secrets.
    pub proof: String,
}

/// Output of `check_exposed_files`.
#[derive(Debug, Clone, Serialize)]
pub struct ExposedFilesOutput {
    /// Base URL that was probed.
    pub base_url: String,
    /// Soft-404 baseline.
    pub baseline: Soft404Baseline,
    /// How many paths were probed.
    pub checked: usize,
    /// Confirmed exposures.
    pub exposed: Vec<ExposedFile>,
    /// Audit records for the session log.
    #[serde(skip)]
    pub audit: Vec<AuditEntry>,
}

/// Input for the `check_exposed_files` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct CheckExposedFilesParams {
    /// Base URL (for example `https://example.com`).
    pub base_url: String,
    /// Override the curated path list.
    pub paths: Option<Vec<String>>,
    /// Cap on probed paths (default 25).
    pub max_paths: Option<usize>,
}

/// Probe curated sensitive paths under `base_url`.
///
/// # Errors
///
/// Propagates [`SentinelError`] for invalid URLs and scope, rate-limit,
/// budget, or transport failures on the baseline probe.
pub async fn check_exposed_files(
    client: &ScopedHttpClient,
    session_id: &str,
    params: CheckExposedFilesParams,
) -> Result<ExposedFilesOutput, SentinelError> {
    let base = Url::parse(&params.base_url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid base URL: {error}")))?;
    let base = with_trailing_slash(base);
    let rules = load_rules()?;
    let max_paths = params.max_paths.unwrap_or(DEFAULT_MAX_PATHS);
    let mut audit = Vec::new();

    // Calibrate against a random-ish nonexistent path.
    let probe_url = base
        .join("sentinel-soft404-probe-9f3c1a7e")
        .map_err(|error| SentinelError::invalid_input(format!("invalid base URL: {error}")))?;
    let started = Instant::now();
    let baseline_response = client
        .execute(ScopedRequest::get(probe_url.clone()))
        .await?;
    let baseline = Soft404Baseline {
        status: baseline_response.status.as_u16(),
        content_length: baseline_response.body.len(),
        body_sha256: sha256_hex(&baseline_response.body),
    };
    audit.push(
        AuditEntry::allowed(session_id, "check_exposed_files", "GET", probe_url.as_str())
            .with_status(baseline.status)
            .with_duration_ms(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
    );

    let mut selected: Vec<ExposedFileRule> = match &params.paths {
        Some(paths) => rules
            .rules
            .iter()
            .filter(|rule| paths.contains(&rule.path))
            .cloned()
            .collect(),
        None => rules.rules.clone(),
    };
    selected.truncate(max_paths);

    let mut exposed = Vec::new();
    let mut checked = 0;
    for rule in selected {
        checked += 1;
        let Ok(url) = base.join(&rule.path) else {
            continue;
        };
        let started = Instant::now();
        let Ok(response) = client.execute(ScopedRequest::get(url.clone())).await else {
            continue;
        };
        audit.push(
            AuditEntry::allowed(session_id, "check_exposed_files", "GET", url.as_str())
                .with_status(response.status.as_u16())
                .with_duration_ms(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
        );
        if !response.status.is_success() {
            continue;
        }
        // Suppress SPA catch-all responses that mirror the soft-404 baseline.
        if is_soft_404(&response.body, &baseline, response.status.as_u16()) {
            continue;
        }
        let body = String::from_utf8_lossy(&response.body);
        if !rule.validate.matches(&body, &response.body) {
            continue;
        }
        exposed.push(ExposedFile {
            path: rule.path.clone(),
            url: url.to_string(),
            status: response.status.as_u16(),
            severity: rule.severity.clone(),
            description: rule.description.clone(),
            proof: proof(&rule, &body),
        });
    }

    Ok(ExposedFilesOutput {
        base_url: base.to_string(),
        baseline,
        checked,
        exposed,
        audit,
    })
}

/// Load the embedded rule list.
///
/// # Errors
///
/// Returns [`SentinelError::Internal`] if the embedded YAML is malformed.
pub fn load_rules() -> Result<ExposedFileRules, SentinelError> {
    serde_yaml_ng::from_str(DEFAULT_RULES).map_err(|error| SentinelError::Internal {
        message: format!("invalid exposed-files rule list: {error}"),
    })
}

fn with_trailing_slash(mut url: Url) -> Url {
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    url.set_query(None);
    url.set_fragment(None);
    url
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn is_soft_404(body: &[u8], baseline: &Soft404Baseline, status: u16) -> bool {
    if status != baseline.status {
        return false;
    }
    if sha256_hex(body) == baseline.body_sha256 {
        return true;
    }
    // Near-identical length with the same status is a strong catch-all signal
    // (only meaningful for substantial pages; tiny bodies are too easy to
    // collide with real files).
    let length = body.len();
    let baseline_length = baseline.content_length;
    baseline_length >= 256 && length.abs_diff(baseline_length) <= baseline_length / 20
}

fn unescape(value: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => bytes.push(b'\n'),
                Some('t') => bytes.push(b'\t'),
                Some('r') => bytes.push(b'\r'),
                Some('0') => bytes.push(0),
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(code) {
                            let mut buffer = [0_u8; 4];
                            bytes.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
                        }
                    }
                }
                Some(other) => {
                    let mut buffer = [0_u8; 4];
                    bytes.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
                }
                None => bytes.push(b'\\'),
            }
        } else {
            let mut buffer = [0_u8; 4];
            bytes.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
        }
    }
    bytes
}

/// Build a proof string that never contains a raw secret.
fn proof(rule: &ExposedFileRule, body: &str) -> String {
    if rule.path == ".env" {
        let key_regex = Regex::new(r"(?m)^([A-Za-z_][A-Za-z0-9_]*)=").expect("static regex");
        let keys: Vec<String> = key_regex
            .captures_iter(body)
            .filter_map(|captures| captures.get(1).map(|key| key.as_str().to_owned()))
            .collect();
        return format!("environment keys present: {}", keys.join(", "));
    }
    let mut content = UntrustedContent::new("exposed-files", "proof", body);
    content.sanitize_control_chars();
    let redacted = redact_sensitive(&content.body);
    let snippet: String = redacted.chars().take(160).collect();
    snippet.replace('\n', "\\n")
}
