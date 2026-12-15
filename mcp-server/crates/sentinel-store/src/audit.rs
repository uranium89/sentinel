//! Append-only audit log entries.
//!
//! Every outbound request attempt (allowed or blocked) is recorded here
//! (safety invariant INV-8). Entries never contain credentials or body
//! content, only metadata.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// One audited request attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// When the attempt happened (UTC).
    pub timestamp: DateTime<Utc>,
    /// Session that made the attempt.
    pub session_id: String,
    /// Tool that initiated the request.
    pub tool_name: String,
    /// HTTP method (or action name for non-HTTP tools).
    pub method: String,
    /// Target URL (no credentials).
    pub url: String,
    /// Whether the scope guard allowed the request.
    pub allowed: bool,
    /// Why the request was blocked, when it was.
    pub block_reason: Option<String>,
    /// Response status, when a response was received.
    pub status_code: Option<u16>,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

impl AuditEntry {
    /// Record an allowed request.
    #[must_use]
    pub fn allowed(session_id: &str, tool_name: &str, method: &str, url: &str) -> Self {
        Self {
            timestamp: Utc::now(),
            session_id: session_id.to_owned(),
            tool_name: tool_name.to_owned(),
            method: method.to_owned(),
            url: url.to_owned(),
            allowed: true,
            block_reason: None,
            status_code: None,
            duration_ms: 0,
        }
    }

    /// Record a blocked request.
    #[must_use]
    pub fn blocked(
        session_id: &str,
        tool_name: &str,
        method: &str,
        url: &str,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            timestamp: Utc::now(),
            session_id: session_id.to_owned(),
            tool_name: tool_name.to_owned(),
            method: method.to_owned(),
            url: url.to_owned(),
            allowed: false,
            block_reason: Some(reason.into()),
            status_code: None,
            duration_ms: 0,
        }
    }

    /// Attach a response status code.
    #[must_use]
    pub fn with_status(mut self, status_code: u16) -> Self {
        self.status_code = Some(status_code);
        self
    }

    /// Attach a duration.
    #[must_use]
    pub fn with_duration_ms(mut self, duration_ms: u64) -> Self {
        self.duration_ms = duration_ms;
        self
    }
}
