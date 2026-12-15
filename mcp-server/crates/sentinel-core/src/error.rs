//! Structured error model shared by every Sentinel crate.
//!
//! Each variant maps to a stable, machine-readable code that MCP tool
//! responses can expose without leaking host details.

use serde::{Deserialize, Serialize};

/// Errors produced by Sentinel crates and tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum SentinelError {
    /// The requested target or path is outside the attested scope.
    #[error("scope violation: {message}")]
    ScopeViolation {
        /// Human-readable explanation.
        message: String,
    },
    /// The target resolved to a blocked address (SSRF/DNS-rebinding defense).
    #[error("SSRF blocked: {message}")]
    SsrfBlocked {
        /// Human-readable explanation.
        message: String,
    },
    /// The per-host or global rate limit was exceeded.
    #[error("rate limit exceeded for {target}")]
    RateLimitExceeded {
        /// Host or target that hit the limit.
        target: String,
    },
    /// The session request budget was exhausted.
    #[error("request budget exhausted")]
    BudgetExhausted,
    /// Caller-supplied input failed validation.
    #[error("invalid input: {message}")]
    InvalidInput {
        /// Human-readable explanation.
        message: String,
    },
    /// A requested resource does not exist.
    #[error("not found: {message}")]
    NotFound {
        /// Human-readable explanation.
        message: String,
    },
    /// A network operation failed (after scope checks passed).
    #[error("network error: {message}")]
    NetworkError {
        /// Human-readable explanation.
        message: String,
    },
    /// A headless browser binary is not available.
    #[error("browser unavailable: {message}")]
    BrowserUnavailable {
        /// Human-readable explanation.
        message: String,
    },
    /// An external scanner binary is not installed.
    #[error("scanner unavailable: {scanner}")]
    ScannerUnavailable {
        /// Binary name that could not be found.
        scanner: String,
    },
    /// An external scanner failed or returned unparsable output.
    #[error("scanner error: {message}")]
    ScannerError {
        /// Human-readable explanation.
        message: String,
    },
    /// An unexpected internal failure.
    #[error("internal error: {message}")]
    Internal {
        /// Human-readable explanation.
        message: String,
    },
}

impl SentinelError {
    /// Stable machine-readable code for MCP error payloads.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ScopeViolation { .. } => "ScopeViolation",
            Self::SsrfBlocked { .. } => "SsrfBlocked",
            Self::RateLimitExceeded { .. } => "RateLimitExceeded",
            Self::BudgetExhausted => "BudgetExhausted",
            Self::InvalidInput { .. } => "InvalidInput",
            Self::NotFound { .. } => "NotFound",
            Self::NetworkError { .. } => "NetworkError",
            Self::BrowserUnavailable { .. } => "BrowserUnavailable",
            Self::ScannerUnavailable { .. } => "ScannerUnavailable",
            Self::ScannerError { .. } => "ScannerError",
            Self::Internal { .. } => "Internal",
        }
    }

    /// Build the JSON error envelope returned to MCP clients.
    #[must_use]
    pub fn to_mcp_error(&self) -> serde_json::Value {
        serde_json::json!({
            "code": self.code(),
            "message": self.to_string(),
        })
    }

    /// Convenience constructor for [`Self::InvalidInput`].
    #[must_use]
    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::InvalidInput {
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SentinelError;

    #[test]
    fn exposes_machine_readable_codes() {
        let error = SentinelError::invalid_input("bad host");
        assert_eq!(error.code(), "InvalidInput");
        let envelope = error.to_mcp_error();
        assert_eq!(envelope["code"], "InvalidInput");
        assert_eq!(envelope["message"], "invalid input: bad host");
    }
}
