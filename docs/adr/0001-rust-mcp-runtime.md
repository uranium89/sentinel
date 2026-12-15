# ADR 0001: Rust MCP runtime

- **Status:** Accepted
- **Date:** 2026-06-01
- **Resolves:** PDR Open Question #1 (implementation language/runtime)

## Context

Sentinel is an MCP server that handles hostile input: arbitrary HTTP
responses, malformed HTML/JS, adversarial headers, and potentially malicious
scanner output. It must run on a security engineer's laptop, in CI, and inside
container images, across Linux, macOS, and Windows. The runtime must be fast,
memory-safe, easy to distribute as a single artifact, and have a mature
async ecosystem for HTTP and process management.

Candidates considered: Rust, Go, TypeScript/Node.js, Python.

## Decision

Use **Rust** (edition 2021 or newer) with:

- **`rmcp`** for the MCP protocol (server and transports),
- **`tokio`** for the async runtime,
- **`reqwest`** with **`rustls`** for HTTP (no OpenSSL runtime dependency),
- **`serde`/`serde_json`** for protocol and report serialization,
- **`clap`** for the CLI surface.

The workspace layout and crate boundaries are defined in
[`../architecture.md`](../architecture.md).

## Consequences

- Memory safety and strong typing make scope enforcement and untrusted-content
  handling auditable at compile time.
- Single static-ish binary per platform simplifies plugin distribution; the
  plugin manifest can point at a per-platform archive.
- Rust has a steeper contribution curve than Python/TypeScript; the workspace
  must compensate with clear crate boundaries and issue-level specs.
- Cross-compilation for macOS/Windows happens in CI, not on developer hosts.

## Alternatives considered

- **Go:** simple static binaries, but the MCP SDK ecosystem and the safety
  ergonomics we need (`Result`-based error handling, ownership of buffers) were
  weaker for this use case.
- **TypeScript/Node.js:** fastest to prototype, but ships a runtime, makes it
  harder to guarantee no out-of-scope sockets from dependency code, and has a
  larger attack surface for a security tool.
- **Python:** excellent security tooling ecosystem, but packaging and
  cross-platform distribution are fragile and performance for crawling is
  weaker.
