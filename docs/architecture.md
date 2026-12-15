# Sentinel Architecture

Sentinel is a security-assessment toolkit for AI agents: a set of MCP tools
backed by a scope-enforcing Rust server, plus methodology skills that tell an
agent how to use those tools responsibly.

## Design principles

1. **Scope first.** Every network operation passes through `ScopeGuard`
   before a socket is opened. A request that cannot be tied to an attested,
   in-scope target is refused.
2. **Local first.** Credentials, evidence, findings, and audit logs stay on
   the host. Nothing is uploaded unless the user explicitly exports it.
3. **Untrusted by default.** Anything fetched from a target is wrapped in
   `UntrustedContent` and sanitized before it reaches the agent.
4. **Safe by construction.** Passive checks and low-active canaries only:
   no weaponized exploits, no brute force, no denial of service.
5. **Single binary.** The server ships as one Rust binary per platform with
   no runtime dependencies beyond the OS.

## Repository layout

```text
.
├── plugin.json                # Claude Code / MCP-compatible plugin manifest
├── skills/                    # 10 methodology skills
│   └── <skill-name>/SKILL.md
├── mcp-server/                # Rust Cargo workspace
│   ├── Cargo.toml
│   ├── rules/                 # YAML passive rule definitions
│   └── crates/
│       ├── sentinel-core/     # Domain types, errors, untrusted-content framing
│       ├── sentinel-scope/    # ScopeGuard, SSRF blocklist, rate limiter
│       ├── sentinel-store/    # Session, finding, evidence and audit stores
│       ├── sentinel-tools/    # MCP tool implementations
│       └── sentinel-server/   # Transport entrypoint (stdio / streamable HTTP)
├── docs/                      # Architecture, ADRs, threat model, guides
├── examples/                  # Example configs and sample reports
└── tests/                     # Cross-crate, red-team and benchmark suites
```

### Crate responsibilities

| Crate | Responsibility | Must not |
|-------|----------------|----------|
| `sentinel-core` | Domain types (`Target`, `Finding`, `Severity`, `UntrustedContent`), structured errors | Perform I/O or open sockets |
| `sentinel-scope` | Attestation, `ScopeGuard`, SSRF IP blocklist, DNS checks, rate limiting | Emit findings or depend on transport |
| `sentinel-store` | In-memory session state, findings, evidence, audit log | Open network connections |
| `sentinel-tools` | MCP tool handlers (HTTP, passive analysis, scanners, reports) | Bypass `ScopeGuard` or `ScopedHttpClient` |
| `sentinel-server` | MCP transports (stdio default, Streamable HTTP), tool registration, CI mode | Contain business logic duplicated from tools |

## Request flow

```text
User attestation
      │
      ▼
  Skill (skills/<name>/SKILL.md)
      │
      ▼
  MCP Tool (sentinel-tools)
      │
      ▼
  ScopeGuard  ──►  Network / external tool
      │                 │
      ▼                 ▼
  AuditStore + FindingStore
      │
      ▼
  UntrustedContent sanitizer
      │
      ▼
  Agent
```

1. The user attests that they own or are authorized to test the targets.
2. A skill selects the appropriate tool and parameters.
3. The tool asks `ScopeGuard` whether the request is in scope; the guard
   resolves the host, rejects private/loopback/link-local addresses unless an
   explicit local-benchmark override is active, and applies rate limits.
4. Responses are analyzed; findings and evidence are written to the stores and
   every significant action is appended to the audit log.
5. Fetched content is sanitized and framed as `UntrustedContent` before the
   agent sees it.

## Transports

- **stdio** (default): the client launches `sentinel-server` as a child
  process. Recommended for local desktop agents.
- **Streamable HTTP**: for IDE/CI integrations that cannot spawn processes.
  The server binds to loopback by default.

## Non-goals (v1)

- Weaponized exploits or post-exploitation tooling
- Credential brute forcing or password spraying
- Denial-of-service or load testing
- Scanning hosts that are not attested and in scope
- Cloud-hosted multi-tenant operation with shared evidence storage

## Related documents

- [ADR 0001: Rust MCP runtime](adr/0001-rust-mcp-runtime.md)
- [ADR 0002: Target clients and transports](adr/0002-target-clients-and-transports.md)
- [ADR 0003: v1 active-probing boundaries](adr/0003-v1-active-probing-boundaries.md)
- [ADR 0004: Vulnerability data sources](adr/0004-vulnerability-data-sources.md)
- [Threat model](threat-model.md)
- [Safety invariants](safety-invariants.md)
