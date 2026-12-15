//! MCP tool implementations for Sentinel.
//!
//! Every tool that touches the network receives a `ScopedHttpClient` or
//! `ScopeGuard` from `sentinel-scope`; no tool may construct its own client
//! (INV-1). Target-derived output is always wrapped in `UntrustedContent`.
#![forbid(unsafe_code)]
#![allow(clippy::module_name_repetitions)]

pub mod advisories;
pub mod analyze_cookies;
pub mod analyze_headers;
pub mod analyze_js;
pub mod auth_profile;
pub mod browser_session;
pub mod check_exposed_files;
pub mod crawl_site;
pub mod export_issues;
pub mod fingerprint_tech;
pub mod html_report;
pub mod http_request;
pub mod ingest_api_schema;
pub mod probe_reflection;
pub mod redact;
pub mod report_generate;
pub mod rule_pack;
pub mod run_scanner;
pub mod sarif;
pub mod scan_dependencies;
pub mod tls_inspect;

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
