//! Scope and authorization attestation types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::SentinelError;

/// How the tester is authorized to test the targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationBasis {
    /// The tester owns the target.
    Owner,
    /// The owner gave written permission.
    WrittenPermission,
    /// The target is part of a bug-bounty program.
    BugBountyProgram,
}

/// A recorded statement that testing is authorized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationAttestation {
    /// Who attested (name or handle).
    pub declared_by: String,
    /// Why testing is authorized.
    pub basis: AuthorizationBasis,
    /// Optional reference: ticket, bounty URL, signed authorization id.
    pub reference: Option<String>,
    /// When the attestation was recorded (UTC).
    pub attested_at: DateTime<Utc>,
}

impl AuthorizationAttestation {
    /// Whether the attestation carries a non-blank declarant.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        !self.declared_by.trim().is_empty()
    }
}

/// A host allowlist entry: either an exact host or a `*.` subdomain pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HostPattern(String);

impl HostPattern {
    /// Parse and normalize a host pattern.
    ///
    /// Accepted forms: `example.com`, `api.example.com`, `*.example.com`.
    /// Schemes, paths, ports, and whitespace are rejected.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::InvalidInput`] when the pattern is empty or
    /// contains anything other than a host (optionally prefixed by `*.`).
    pub fn new(pattern: impl Into<String>) -> Result<Self, SentinelError> {
        let pattern = pattern.into().trim().to_ascii_lowercase();
        if pattern.is_empty() {
            return Err(SentinelError::invalid_input(
                "host pattern must not be empty",
            ));
        }
        if pattern.contains('/') || pattern.contains(':') || pattern.contains('@') {
            return Err(SentinelError::invalid_input(format!(
                "host pattern must be a bare host, got {pattern:?}"
            )));
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return Err(SentinelError::invalid_input(format!(
                    "invalid wildcard host pattern {pattern:?}"
                )));
            }
        } else if pattern.contains('*') {
            return Err(SentinelError::invalid_input(format!(
                "wildcards are only allowed as a leading `*.`, got {pattern:?}"
            )));
        }
        Ok(Self(pattern))
    }

    /// The normalized pattern text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `host` matches this pattern.
    ///
    /// `*.example.com` matches subdomains of `example.com` but not the apex;
    /// add `example.com` separately to include it.
    #[must_use]
    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = self.0.strip_prefix("*.") {
            host.ends_with(&format!(".{suffix}")) && host.len() > suffix.len() + 1
        } else {
            host == self.0
        }
    }
}

/// Everything the scope guard needs to decide whether a request is allowed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopePolicy {
    /// Hosts that may be contacted.
    pub allowed_hosts: Vec<HostPattern>,
    /// Path prefixes that may be requested (empty means all paths).
    pub allowed_paths: Vec<String>,
    /// Path prefixes that must never be requested.
    pub excluded_paths: Vec<String>,
    /// Per-host request rate limit.
    pub rate_limit_rps: f64,
    /// Maximum concurrent in-flight requests.
    pub max_concurrency: usize,
    /// Total request budget for the session.
    pub request_budget: u64,
    /// Whether state-changing methods were explicitly enabled.
    pub allow_destructive_methods: bool,
    /// Explicit override that permits loopback targets. Only for isolated
    /// local benchmark configurations; disabled by default.
    #[serde(default)]
    pub allow_loopback_for_local_benchmark: bool,
    /// Recorded authorization.
    pub attestation: AuthorizationAttestation,
}

impl ScopePolicy {
    /// Validate that the policy is safe to enforce.
    ///
    /// # Errors
    ///
    /// Returns [`SentinelError::InvalidInput`] when the host allowlist is
    /// empty, the attestation has no declarant, or the rate limit is not a
    /// positive finite number.
    pub fn validate(&self) -> Result<(), SentinelError> {
        if self.allowed_hosts.is_empty() {
            return Err(SentinelError::invalid_input(
                "scope policy must allow at least one host",
            ));
        }
        if !self.attestation.is_complete() {
            return Err(SentinelError::invalid_input(
                "scope policy requires a non-blank authorization attestation",
            ));
        }
        if !self.rate_limit_rps.is_finite() || self.rate_limit_rps <= 0.0 {
            return Err(SentinelError::invalid_input(
                "rate_limit_rps must be a positive finite number",
            ));
        }
        if self.max_concurrency == 0 {
            return Err(SentinelError::invalid_input(
                "max_concurrency must be at least 1",
            ));
        }
        if self.request_budget == 0 {
            return Err(SentinelError::invalid_input(
                "request_budget must be at least 1",
            ));
        }
        Ok(())
    }

    /// Whether `host` is on the allowlist.
    #[must_use]
    pub fn host_allowed(&self, host: &str) -> bool {
        self.allowed_hosts
            .iter()
            .any(|pattern| pattern.matches(host))
    }
}
