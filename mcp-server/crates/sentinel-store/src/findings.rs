//! Finding input, filtering, and fingerprinting helpers.

use std::fmt::Write as _;

use sentinel_core::{Confidence, Evidence, Finding, FindingStatus, Severity};
use sha2::{Digest, Sha256};
use url::Url;

/// Input for creating a finding. The store assigns the id, timestamps, and
/// fingerprint.
#[derive(Debug, Clone)]
pub struct NewFinding {
    /// Short title.
    pub title: String,
    /// OWASP category.
    pub category: String,
    /// CWE id.
    pub cwe: Option<String>,
    /// Severity.
    pub severity: Severity,
    /// Confidence.
    pub confidence: Confidence,
    /// Affected URLs.
    pub affected: Vec<Url>,
    /// Evidence.
    pub evidence: Vec<Evidence>,
    /// Description.
    pub description: String,
    /// Impact.
    pub impact: String,
    /// Remediation.
    pub remediation: String,
    /// References.
    pub references: Vec<String>,
}

impl NewFinding {
    /// Start a finding with the required minimum.
    #[must_use]
    pub fn new(title: impl Into<String>, category: impl Into<String>, severity: Severity) -> Self {
        Self {
            title: title.into(),
            category: category.into(),
            cwe: None,
            severity,
            confidence: Confidence::Low,
            affected: Vec::new(),
            evidence: Vec::new(),
            description: String::new(),
            impact: String::new(),
            remediation: String::new(),
            references: Vec::new(),
        }
    }
}

/// Deterministic fingerprint: `sha256(category|cwe|normalized_path|title)`.
#[must_use]
pub fn fingerprint(input: &NewFinding) -> String {
    let normalized_path = input
        .affected
        .first()
        .map(|url| url.path().trim_end_matches('/').to_owned())
        .unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(input.category.as_bytes());
    hasher.update(b"|");
    hasher.update(input.cwe.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"|");
    hasher.update(normalized_path.as_bytes());
    hasher.update(b"|");
    hasher.update(input.title.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    format!("sha256:{hex}")
}

/// Filter for listing findings.
#[derive(Debug, Clone, Default)]
pub struct FindingFilter {
    /// Exact severity.
    pub severity: Option<Severity>,
    /// Minimum severity (inclusive).
    pub min_severity: Option<Severity>,
    /// Exact status.
    pub status: Option<FindingStatus>,
    /// Category substring (case-insensitive).
    pub category: Option<String>,
}

impl FindingFilter {
    /// Whether `finding` passes this filter.
    #[must_use]
    pub fn matches(&self, finding: &Finding) -> bool {
        if let Some(severity) = self.severity {
            if finding.severity != severity {
                return false;
            }
        }
        if let Some(min) = self.min_severity {
            if finding.severity < min {
                return false;
            }
        }
        if let Some(status) = self.status {
            if finding.status != status {
                return false;
            }
        }
        if let Some(category) = &self.category {
            if !finding
                .category
                .to_lowercase()
                .contains(&category.to_lowercase())
            {
                return false;
            }
        }
        true
    }
}

/// Mutable fields for updating a finding.
#[derive(Debug, Clone, Default)]
pub struct FindingUpdate {
    /// New status.
    pub status: Option<FindingStatus>,
    /// New severity.
    pub severity: Option<Severity>,
    /// New confidence.
    pub confidence: Option<Confidence>,
    /// Evidence to append.
    pub add_evidence: Vec<Evidence>,
    /// Replacement description.
    pub description: Option<String>,
}

/// Whether a finding still counts as active for deduplication.
#[must_use]
pub fn is_active(finding: &Finding) -> bool {
    !matches!(
        finding.status,
        FindingStatus::FalsePositive | FindingStatus::Fixed
    )
}

#[cfg(test)]
mod tests {
    use sentinel_core::{Evidence, Severity};
    use url::Url;

    use super::{fingerprint, NewFinding};

    fn input(title: &str, url: &str) -> NewFinding {
        let mut finding = NewFinding::new(title, "A05:2021", Severity::Medium);
        finding.affected = vec![Url::parse(url).unwrap()];
        finding
    }

    #[test]
    fn fingerprint_is_deterministic_and_path_normalized() {
        let one = fingerprint(&input("Missing CSP", "https://example.com/login/"));
        let two = fingerprint(&input("Missing CSP", "https://example.com/login"));
        assert_eq!(one, two);
        assert!(one.starts_with("sha256:"));
        let other = fingerprint(&input("Missing CSP", "https://example.com/admin"));
        assert_ne!(one, other);
    }

    #[test]
    fn fingerprint_changes_with_evidence_independent_fields() {
        let mut first = input("Missing CSP", "https://example.com/login");
        first.cwe = Some("CWE-693".to_owned());
        let second = input("Missing CSP", "https://example.com/login");
        assert_ne!(fingerprint(&first), fingerprint(&second));
        let mut third = second.clone();
        third.evidence.push(Evidence::Tls {
            summary: "CN=example.com".to_owned(),
        });
        // Evidence is not part of the fingerprint.
        assert_eq!(fingerprint(&second), fingerprint(&third));
    }
}
