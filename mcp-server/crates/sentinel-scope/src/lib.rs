//! Scope enforcement for Sentinel: attestation, `ScopeGuard`, the SSRF IP
//! blocklist, DNS pinning, and rate limiting.
//!
//! This is the only crate allowed to construct outbound network clients or
//! resolve DNS (safety invariant INV-1).
#![forbid(unsafe_code)]
#![allow(clippy::module_name_repetitions)]

pub mod export_client;
pub mod guard;
pub mod http_client;
pub mod ip_guard;
pub mod osv;

pub use export_client::{ExportClient, ExportRequest, ExportResponse};
pub use guard::{validate_resolved_addrs, ScopeGuard, ValidatedTarget, DEFAULT_RATE_LIMIT_RPS};
pub use http_client::{ScopedHttpClient, ScopedRequest, ScopedResponse};
pub use ip_guard::is_blocked_ip;
pub use osv::{OsvClient, OsvPackage, OsvQuery, OsvVuln};
pub use reqwest::Method;

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
