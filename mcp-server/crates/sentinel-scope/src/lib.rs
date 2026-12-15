//! Scope enforcement for Sentinel: attestation, `ScopeGuard`, the SSRF IP
//! blocklist, DNS pinning, and rate limiting.
//!
//! This is the only crate allowed to construct outbound network clients or
//! resolve DNS (safety invariant INV-1).
#![forbid(unsafe_code)]

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
