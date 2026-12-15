# ADR 0002: Target clients and transports

- **Status:** Accepted
- **Date:** 2026-06-01
- **Resolves:** PDR Open Question #2 (target clients)

## Context

The MCP ecosystem has several client shapes: desktop agents that spawn local
servers, IDE integrations that prefer HTTP endpoints, and generic clients that
support either. Sentinel is a local-first security tool: it must not silently
expose an HTTP listener to a network, and the default experience must be a
one-line install from the plugin marketplace.

## Decision

Support, in order of priority:

1. **Claude Code** and **Claude Cowork** (primary v1 targets), configured via
   `plugin.json`.
2. **Generic MCP clients** that speak stdio or Streamable HTTP.

Transports:

- **stdio** is the default and the only transport enabled without explicit
  configuration.
- **Streamable HTTP** is opt-in (`--transport http`), binds to
  `127.0.0.1:8787` by default, and requires an explicit `--listen` to change
  the address. There is no authentication layer in v1, so non-loopback binds
  are refused unless the user passes `--allow-remote-listen` and is warned.

## Consequences

- The server entrypoint must support both transports behind a CLI flag.
- Plugin manifests only need to describe the stdio command.
- CI and container use cases can use HTTP on loopback.
- No cloud/multi-tenant deployment is supported in v1.

## Alternatives considered

- **HTTP-only:** simpler server, but forces a daemon model and a port on the
  user's machine for every client.
- **stdio-only:** safest, but blocks IDE and container integrations.
