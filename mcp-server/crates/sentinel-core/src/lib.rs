//! Core domain types, finding schema, and structured errors for Sentinel.
//!
//! This crate is pure: it performs no I/O and opens no sockets. It defines
//! the shared vocabulary (targets, severities, findings, untrusted-content
//! envelopes) used by every other crate.
#![forbid(unsafe_code)]

/// Crate version, reported in MCP `serverInfo` responses.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn exposes_crate_version() {
        let parts: Vec<&str> = VERSION.split('.').collect();
        assert!(
            parts.len() >= 3,
            "expected semver-like version, got {VERSION}"
        );
        assert!(parts.iter().all(|part| !part.is_empty()));
    }
}
