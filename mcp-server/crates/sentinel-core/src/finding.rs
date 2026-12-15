//! Finding and evidence types matching the PDR Section 7.3 JSON schema.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

/// Impact rating of a finding. Ordering follows severity (`Info` lowest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational observation.
    Info,
    /// Low impact.
    Low,
    /// Medium impact.
    Medium,
    /// High impact.
    High,
    /// Critical impact.
    Critical,
}

impl Severity {
    /// Lowercase string used in reports and CI thresholds.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// How sure Sentinel is that a finding is real.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Heuristic or needs manual verification.
    Low,
    /// Strong signal but not reproduced.
    Medium,
    /// Reproduced or directly observed.
    High,
}

/// Lifecycle state of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    /// Reported but not triaged.
    Draft,
    /// Confirmed by a human or a deterministic check.
    Verified,
    /// Triaged as not exploitable.
    FalsePositive,
    /// Accepted by the owner without remediation.
    AcceptedRisk,
    /// Remediated by the target owner.
    Fixed,
}

/// Evidence supporting a finding. Everything is stored as text or a path,
/// never as a live secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Evidence {
    /// HTTP request/response pair (already redacted when `redacted` is true).
    Http {
        /// Redacted request line and headers.
        request: String,
        /// Redacted response status and headers.
        response: String,
        /// Whether secret redaction has been applied.
        redacted: bool,
    },
    /// TLS certificate summary.
    Tls {
        /// Textual certificate summary (issuer, subject, validity, SANs).
        summary: String,
    },
    /// DOM snippet.
    Dom {
        /// CSS selector that located the node.
        selector: String,
        /// Sanitized HTML snippet.
        snippet: String,
    },
    /// Screenshot artifact path on the host.
    Screenshot {
        /// Local path to the screenshot file.
        path: String,
    },
    /// Raw output reference from an external scanner.
    Scanner {
        /// Scanner name (for example `nuclei`).
        tool: String,
        /// Template or rule id that produced the result.
        raw_id: String,
    },
}

/// A single security finding in the PDR 7.3 shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable per-session identifier, for example `F-0001`.
    pub id: String,
    /// Short human-readable title.
    pub title: String,
    /// OWASP Top 10 category, for example `A01:2021 - Broken Access Control`.
    pub category: String,
    /// CWE identifier, for example `CWE-79`.
    pub cwe: Option<String>,
    /// Impact rating.
    pub severity: Severity,
    /// Confidence in the finding.
    pub confidence: Confidence,
    /// Affected URLs.
    pub affected: Vec<Url>,
    /// Supporting evidence.
    pub evidence: Vec<Evidence>,
    /// What was observed.
    pub description: String,
    /// Why it matters.
    pub impact: String,
    /// Suggested fix.
    pub remediation: String,
    /// External references (CVE, OWASP, vendor docs).
    pub references: Vec<String>,
    /// Lifecycle status.
    pub status: FindingStatus,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last update timestamp (UTC).
    pub updated_at: DateTime<Utc>,
    /// Stable deduplication fingerprint, for example `sha256:...`.
    pub fingerprint: String,
}

impl Finding {
    /// Create a draft finding with `now` as both timestamps.
    #[must_use]
    pub fn draft(
        id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        fingerprint: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: id.into(),
            title: title.into(),
            category: String::new(),
            cwe: None,
            severity,
            confidence: Confidence::Low,
            affected: Vec::new(),
            evidence: Vec::new(),
            description: String::new(),
            impact: String::new(),
            remediation: String::new(),
            references: Vec::new(),
            status: FindingStatus::Draft,
            created_at: now,
            updated_at: now,
            fingerprint: fingerprint.into(),
        }
    }
}
