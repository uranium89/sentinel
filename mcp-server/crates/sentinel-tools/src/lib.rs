//! MCP tool implementations for Sentinel.
//!
//! Every tool that touches the network receives a `ScopedHttpClient` or
//! `ScopeGuard` from `sentinel-scope`; no tool may construct its own client
//! (INV-1). Target-derived output is always wrapped in `UntrustedContent`.
#![forbid(unsafe_code)]
#![allow(clippy::module_name_repetitions)]

pub mod crawl_site;
pub mod http_request;

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
