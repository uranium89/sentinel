//! Session, finding, evidence, and audit-log storage for Sentinel.
//!
//! Secrets held here are zeroized on drop and never serialized (INV-5).
#![forbid(unsafe_code)]
#![allow(clippy::module_name_repetitions)]

pub mod audit;
pub mod auth;
pub mod diff;
pub mod findings;
pub mod session;

pub use audit::AuditEntry;
pub use auth::{AuthProfile, MemoryAuthStore};
pub use diff::{diff_findings, DeltaFinding, FindingDelta};
pub use findings::{fingerprint, FindingFilter, FindingUpdate, NewFinding};
pub use session::SessionStore;

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
