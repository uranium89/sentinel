//! Sentinel MCP server library: tool surface, shared state, and transports.
#![forbid(unsafe_code)]
#![allow(clippy::module_name_repetitions)]

pub mod server;
pub mod state;

pub use server::SentinelServer;
pub use state::AppState;
