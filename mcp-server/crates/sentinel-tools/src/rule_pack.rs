//! Plugin-extensible passive YAML rule packs (FR-10).
//!
//! Packs are loaded only from an explicitly configured directory (INV-6),
//! validated against a schema, and every regex is compiled with bounded
//! size limits to prevent `ReDoS`. Path rules execute through
//! [`ScopedHttpClient`], so they can never escape the attested scope.

use std::collections::BTreeMap;
use std::path::Path;

use regex::{Regex, RegexBuilder};
use schemars::JsonSchema;
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{ScopedHttpClient, ScopedRequest};
use serde::{Deserialize, Serialize};
use url::Url;

/// Maximum size of one rule-pack file.
pub const MAX_RULE_PACK_BYTES: usize = 512 * 1024;
/// Maximum number of rules in one pack.
pub const MAX_RULES_PER_PACK: usize = 500;
/// Maximum number of pack files loaded.
pub const MAX_RULE_PACK_FILES: usize = 32;
/// Compiled-size limit for regular expressions (1 MiB).
pub const REGEX_SIZE_LIMIT: usize = 1024 * 1024;
/// DFA-size limit for regular expressions (1 MiB).
pub const REGEX_DFA_SIZE_LIMIT: usize = 1024 * 1024;

/// One rule pack as authored in YAML.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct RulePack {
    /// Pack name.
    pub name: String,
    /// Pack version.
    pub version: String,
    /// Rules.
    #[serde(default)]
    pub rules: Vec<PassiveRule>,
}

/// One declarative passive rule.
///
/// Exactly one shape is valid:
/// - `header` alone: header must be absent,
/// - `header` + `pattern`: header value must match,
/// - `pattern` alone: response body must match,
/// - `path`: relative path that must answer successfully.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct PassiveRule {
    /// Stable rule id.
    pub id: String,
    /// Short title.
    pub title: String,
    /// Severity label (`info`/`low`/`medium`/`high`/`critical`).
    pub severity: String,
    /// Related CWE.
    pub cwe: Option<String>,
    /// Related OWASP category.
    pub owasp: Option<String>,
    /// Suggested fix.
    pub remediation: Option<String>,
    /// References.
    #[serde(default)]
    pub references: Vec<String>,
    /// Header to inspect.
    pub header: Option<String>,
    /// Regex to apply.
    pub pattern: Option<String>,
    /// Relative path to probe.
    pub path: Option<String>,
}

/// A validated, regex-compiled rule.
#[derive(Debug)]
pub struct CompiledRule {
    /// Rule id.
    pub id: String,
    /// Title.
    pub title: String,
    /// Severity.
    pub severity: String,
    /// CWE.
    pub cwe: Option<String>,
    /// OWASP.
    pub owasp: Option<String>,
    /// Remediation.
    pub remediation: Option<String>,
    /// References.
    pub references: Vec<String>,
    /// Matcher.
    pub matcher: CompiledMatcher,
}

/// Compiled matcher variants.
#[derive(Debug)]
pub enum CompiledMatcher {
    /// Header must be absent.
    HeaderAbsent(String),
    /// Header value must match.
    HeaderRegex(String, Regex),
    /// Body must match.
    BodyRegex(Regex),
    /// Relative path must answer successfully.
    Path(String),
}

/// A validated rule pack.
#[derive(Debug)]
pub struct CompiledRulePack {
    /// Pack name.
    pub name: String,
    /// Pack version.
    pub version: String,
    /// Compiled rules.
    pub rules: Vec<CompiledRule>,
}

/// Data available to passive rules.
pub struct TargetData<'a> {
    /// Response headers (lowercase keys).
    pub headers: &'a BTreeMap<String, String>,
    /// Response body.
    pub body: &'a str,
    /// Page URL (base for path rules).
    pub page_url: &'a Url,
}

/// One rule match.
#[derive(Debug, Clone, Serialize)]
pub struct RuleMatch {
    /// Pack name.
    pub pack: String,
    /// Rule id.
    pub rule_id: String,
    /// Title.
    pub title: String,
    /// Severity.
    pub severity: String,
    /// CWE.
    pub cwe: Option<String>,
    /// OWASP.
    pub owasp: Option<String>,
    /// Remediation.
    pub remediation: Option<String>,
    /// References.
    pub references: Vec<String>,
    /// Sanitized evidence.
    pub evidence: String,
}

fn sanitize(value: &str) -> String {
    let mut content = UntrustedContent::new("rule-pack", "evidence", value);
    content.sanitize_control_chars();
    content.body.chars().take(200).collect()
}

fn compile_regex(pattern: &str, rule_id: &str) -> Result<Regex, SentinelError> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|error| {
            SentinelError::invalid_input(format!(
                "rule {rule_id}: invalid or oversized regex: {error}"
            ))
        })
}

impl PassiveRule {
    fn compile(&self) -> Result<CompiledRule, SentinelError> {
        let matcher = match (&self.header, &self.pattern, &self.path) {
            (Some(header), Some(pattern), None) => CompiledMatcher::HeaderRegex(
                header.to_ascii_lowercase(),
                compile_regex(pattern, &self.id)?,
            ),
            (Some(header), None, None) => {
                CompiledMatcher::HeaderAbsent(header.to_ascii_lowercase())
            }
            (None, Some(pattern), None) => {
                CompiledMatcher::BodyRegex(compile_regex(pattern, &self.id)?)
            }
            (None, None, Some(path)) => {
                validate_relative_path(path, &self.id)?;
                CompiledMatcher::Path(path.clone())
            }
            _ => {
                return Err(SentinelError::invalid_input(format!(
                    "rule {}: specify exactly one of (header), (header + pattern), (pattern), or (path)",
                    self.id
                )));
            }
        };
        Ok(CompiledRule {
            id: self.id.clone(),
            title: self.title.clone(),
            severity: self.severity.clone(),
            cwe: self.cwe.clone(),
            owasp: self.owasp.clone(),
            remediation: self.remediation.clone(),
            references: self.references.clone(),
            matcher,
        })
    }
}

fn validate_relative_path(path: &str, rule_id: &str) -> Result<(), SentinelError> {
    let invalid = path.is_empty()
        || path.starts_with('/')
        || path.contains("..")
        || path.contains(':')
        || path.contains('\\');
    if invalid {
        return Err(SentinelError::invalid_input(format!(
            "rule {rule_id}: path must be a relative path without `..`, got {path:?}"
        )));
    }
    Ok(())
}

/// Parse and compile one rule pack from YAML.
///
/// # Errors
///
/// Returns [`SentinelError::InvalidInput`] for malformed, oversized, or
/// invalid packs (bad regex, too many rules, ambiguous matchers).
pub fn compile_rule_pack(yaml: &str) -> Result<CompiledRulePack, SentinelError> {
    if yaml.len() > MAX_RULE_PACK_BYTES {
        return Err(SentinelError::invalid_input(format!(
            "rule pack exceeds {MAX_RULE_PACK_BYTES} bytes"
        )));
    }
    let pack: RulePack = serde_yaml_ng::from_str(yaml)
        .map_err(|error| SentinelError::invalid_input(format!("invalid rule pack: {error}")))?;
    if pack.name.trim().is_empty() || pack.version.trim().is_empty() {
        return Err(SentinelError::invalid_input(
            "rule pack requires non-empty name and version",
        ));
    }
    if pack.rules.len() > MAX_RULES_PER_PACK {
        return Err(SentinelError::invalid_input(format!(
            "rule pack {} has more than {MAX_RULES_PER_PACK} rules",
            pack.name
        )));
    }
    let rules = pack
        .rules
        .iter()
        .map(PassiveRule::compile)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CompiledRulePack {
        name: pack.name,
        version: pack.version,
        rules,
    })
}

/// Load every `*.yaml`/`*.yml` pack from `rules_dir`.
///
/// # Errors
///
/// Returns [`SentinelError::InvalidInput`] when the directory is missing or
/// contains invalid packs, and [`SentinelError::Internal`] on I/O errors.
pub fn load_rule_packs(rules_dir: &Path) -> Result<Vec<CompiledRulePack>, SentinelError> {
    if !rules_dir.is_dir() {
        return Err(SentinelError::invalid_input(format!(
            "rules directory {} does not exist",
            rules_dir.display()
        )));
    }
    let mut entries: Vec<_> = std::fs::read_dir(rules_dir)
        .map_err(|error| SentinelError::Internal {
            message: format!("failed to read rules directory: {error}"),
        })?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "yaml" || extension == "yml")
        })
        .collect();
    entries.sort();
    entries.truncate(MAX_RULE_PACK_FILES);

    let mut packs = Vec::new();
    for path in entries {
        let content = std::fs::read_to_string(&path).map_err(|error| SentinelError::Internal {
            message: format!("failed to read {}: {error}", path.display()),
        })?;
        packs.push(compile_rule_pack(&content).map_err(|error| {
            SentinelError::invalid_input(format!("{}: {error}", path.display()))
        })?);
    }
    Ok(packs)
}

/// Evaluate packs against one target.
///
/// Header/body rules are passive. Path rules issue a scoped `GET` and match
/// on a successful response; they require `client` and are always checked by
/// [`ScopeGuard`].
///
/// # Errors
///
/// Returns [`SentinelError`] when a path rule is present without a client or
/// a scoped request fails for scope/transport reasons.
pub async fn evaluate_rules(
    client: Option<&ScopedHttpClient>,
    packs: &[CompiledRulePack],
    target: &TargetData<'_>,
) -> Result<Vec<RuleMatch>, SentinelError> {
    let mut matches = Vec::new();
    for pack in packs {
        for rule in &pack.rules {
            let evidence = match &rule.matcher {
                CompiledMatcher::HeaderAbsent(header) => {
                    if target.headers.contains_key(header) {
                        None
                    } else {
                        Some(format!("header {header:?} is missing"))
                    }
                }
                CompiledMatcher::HeaderRegex(header, regex) => target
                    .headers
                    .get(header)
                    .filter(|value| regex.is_match(value))
                    .map(|value| format!("{}: {}", header, sanitize(value))),
                CompiledMatcher::BodyRegex(regex) => regex
                    .find(target.body)
                    .map(|found| sanitize(found.as_str())),
                CompiledMatcher::Path(path) => {
                    let client = client.ok_or_else(|| {
                        SentinelError::invalid_input("path rules require an active scope")
                    })?;
                    let url = target.page_url.join(path).map_err(|error| {
                        SentinelError::invalid_input(format!(
                            "rule {}: cannot resolve path {path:?}: {error}",
                            rule.id
                        ))
                    })?;
                    let response = client.execute(ScopedRequest::get(url.clone())).await?;
                    if response.status.is_success() {
                        Some(format!("{url} returned {}", response.status.as_u16()))
                    } else {
                        None
                    }
                }
            };
            if let Some(evidence) = evidence {
                matches.push(RuleMatch {
                    pack: pack.name.clone(),
                    rule_id: rule.id.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity.clone(),
                    cwe: rule.cwe.clone(),
                    owasp: rule.owasp.clone(),
                    remediation: rule.remediation.clone(),
                    references: rule.references.clone(),
                    evidence,
                });
            }
        }
    }
    Ok(matches)
}
