//! Sentinel MCP server entrypoint.
//!
//! Transports: `stdio` (default) and Streamable HTTP (opt-in, loopback bind).
#![forbid(unsafe_code)]

fn main() {
    let version = sentinel_core::VERSION;
    println!("sentinel-server {version}");
}
