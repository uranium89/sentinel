//! Sentinel MCP server library: tool surface, shared state, and transports.
#![forbid(unsafe_code)]
#![allow(clippy::module_name_repetitions)]

pub mod ci;
pub mod server;
pub mod state;

pub use ci::{CiConfig, CiOptions, CiReport};
pub use server::SentinelServer;
pub use state::AppState;
