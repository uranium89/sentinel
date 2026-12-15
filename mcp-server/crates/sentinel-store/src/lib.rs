//! Session, finding, evidence, and audit-log storage for Sentinel.
//!
//! Secrets held here are zeroized on drop and never serialized (INV-5).
#![forbid(unsafe_code)]

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
