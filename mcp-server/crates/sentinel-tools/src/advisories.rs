//! Local OSV advisory cache and `SemVer` matching.
//!
//! The cache is embedded, so scanning works fully offline with zero outbound
//! calls (ADR 0004).

use semver::{Version, VersionReq};
use sentinel_core::SentinelError;
use serde::{Deserialize, Serialize};

/// Embedded advisory cache.
pub const DEFAULT_CACHE: &str = include_str!("../../../rules/osv-frontend-cache.json");

/// Parsed advisory index.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AdvisoryIndex {
    /// Ecosystem of the cache (`npm`).
    #[serde(default)]
    pub ecosystem: String,
    /// All advisories.
    pub advisories: Vec<AdvisoryRecord>,
}

/// One OSV-style advisory record.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AdvisoryRecord {
    /// Primary OSV/GHSA id.
    pub id: String,
    /// CVE/GHSA aliases.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Affected package name.
    pub package: String,
    /// Ecosystem (`npm`).
    #[serde(default = "default_ecosystem")]
    pub ecosystem: String,
    /// `SemVer` requirements of affected versions (OR-ed together).
    #[serde(default)]
    pub affected_ranges: Vec<String>,
    /// First patched version, when known.
    #[serde(default)]
    pub fixed_version: Option<String>,
    /// Severity label.
    #[serde(default)]
    pub severity: String,
    /// Related CWE.
    #[serde(default)]
    pub cwe: Option<String>,
    /// Short summary.
    #[serde(default)]
    pub summary: String,
    /// Reference URLs.
    #[serde(default)]
    pub references: Vec<String>,
}

fn default_ecosystem() -> String {
    "npm".to_owned()
}

impl AdvisoryIndex {
    /// Parse an OSV-style JSON cache.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::InvalidInput`] for malformed JSON.
    pub fn load(json: &str) -> Result<Self, SentinelError> {
        serde_json::from_str(json).map_err(|error| {
            SentinelError::invalid_input(format!("invalid advisory cache: {error}"))
        })
    }

    /// Advisories affecting `name@version`.
    ///
    /// Returns an empty list when the version is not valid `SemVer`; the caller
    /// reports it as unmatched rather than guessing.
    #[must_use]
    pub fn match_library(&self, name: &str, version: &str) -> Vec<&AdvisoryRecord> {
        let Ok(parsed) = parse_version(version) else {
            return Vec::new();
        };
        self.advisories
            .iter()
            .filter(|advisory| {
                advisory.package.eq_ignore_ascii_case(name.trim()) && advisory.is_affected(&parsed)
            })
            .collect()
    }
}

impl AdvisoryRecord {
    /// Whether `version` falls in any affected range.
    #[must_use]
    pub fn is_affected(&self, version: &Version) -> bool {
        self.affected_ranges.iter().any(|range| {
            VersionReq::parse(range).is_ok_and(|requirement| requirement.matches(version))
        })
    }
}

/// Parse a possibly-loose JS version (`v3.4`, `3.4.1`) as `SemVer`.
///
/// # Errors
///
/// Returns [`SentinelError::InvalidInput`] when the value cannot be normalized.
pub fn parse_version(raw: &str) -> Result<Version, SentinelError> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let mut parts: Vec<&str> = trimmed.splitn(3, '.').collect();
    while parts.len() < 3 {
        parts.push("0");
    }
    let normalized = parts.join(".");
    Version::parse(&normalized)
        .map_err(|error| SentinelError::invalid_input(format!("invalid semver {raw:?}: {error}")))
}

#[cfg(test)]
mod tests {
    use super::{parse_version, AdvisoryIndex, DEFAULT_CACHE};

    #[test]
    fn normalizes_loose_versions() {
        assert_eq!(parse_version("3.4").unwrap().to_string(), "3.4.0");
        assert_eq!(parse_version("v3.4.1").unwrap().to_string(), "3.4.1");
        assert!(parse_version("not-a-version").is_err());
    }

    #[test]
    fn matches_only_affected_ranges() {
        let index = AdvisoryIndex::load(DEFAULT_CACHE).unwrap();
        assert!(!index.match_library("jQuery", "3.4.1").is_empty());
        assert!(index.match_library("jquery", "3.7.1").is_empty());
        assert!(!index.match_library("lodash", "4.17.15").is_empty());
        assert!(index.match_library("lodash", "4.17.21").is_empty());
    }
}
