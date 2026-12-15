# Sentinel

Security skills and MCP tools for AI agents: scoped, passive-first web
security assessment with a Rust MCP server and a set of methodology skills.

> **Authorized testing only.** Use Sentinel only on systems you own or have
> written permission to test. Every session requires an explicit authorization
> attestation, and every request is checked against the attested scope.
> Sentinel does not provide weaponized exploits, brute forcing, denial of
> service, persistence, or lateral movement.

## What it does

- **Scope enforcement first**: host/path allowlists, SSRF blocklist (loopback,
  private, link-local/cloud metadata, CGNAT, IPv6 ULA), DNS pinning, redirect
  re-validation, rate limits, concurrency caps, and request budgets.
- **Passive-first analysis**: response headers and CORS, cookie attributes,
  TLS certificate and protocol review, technology fingerprinting.
- **Scoped interaction**: bounded crawling, single HTTP requests, safe
  reflection canaries, exposed-file probing with soft-404 calibration, JS
  bundle review, offline OSV dependency matching, and vetted scanner wrappers
  (Nuclei safe templates, ZAP baseline).
- **Reporting**: Markdown, JSON (versioned schema), standalone HTML, and SARIF
  2.1.0 with mandatory secret/PII redaction.
- **10 methodology skills** for orchestrating an assessment, from scoping to
  triage and report writing.
- **CI mode**: non-interactive pipeline with deterministic exit codes.

## Requirements

- Rust 1.88+ (for building)
- Optional: Chromium (browser tool), Nuclei, OWASP ZAP (scanner wrappers),
  Docker (container image and benchmarks)

## Build and test

```bash
cargo build --manifest-path mcp-server/Cargo.toml -p sentinel-server
cargo test --manifest-path mcp-server/Cargo.toml --workspace
cargo clippy --manifest-path mcp-server/Cargo.toml --workspace --all-targets -- -D warnings
cargo fmt --manifest-path mcp-server/Cargo.toml --all -- --check
```

## Run

```bash
# MCP over stdio (default; what the plugin manifest launches)
./mcp-server/target/debug/sentinel-server --transport stdio --data-dir ./sentinel-data

# MCP over Streamable HTTP (loopback by default)
./mcp-server/target/debug/sentinel-server --transport http --bind 127.0.0.1:8787 --data-dir ./sentinel-data

# Non-interactive CI assessment
./mcp-server/target/debug/sentinel-server ci \
  --config sentinel-ci.yaml --fail-on high --format sarif --out sentinel.sarif
```

## Container

```bash
docker build -t sentinel .
docker run --rm -i sentinel                      # stdio MCP
docker run --rm -p 127.0.0.1:8787:8787 \
  -e SENTINEL_HTTP_TOKEN=change-me sentinel \
  --transport http --bind 0.0.0.0:8787 --allow-remote-listen
```

The image runs as non-root UID/GID `10001:10001`.

## Layout

```text
plugin.json                 plugin manifest (skills + MCP server)
skills/                     10 methodology skills (SKILL.md)
mcp-server/                 Rust workspace
  crates/sentinel-core      domain types, findings, errors
  crates/sentinel-scope     ScopeGuard, SSRF blocklist, rate limits, HTTP client
  crates/sentinel-store     session/finding/audit persistence, memory auth
  crates/sentinel-tools     MCP tool implementations
  crates/sentinel-server    transports, tool registration, CI mode
  rules/                    YAML rule/signature data
docs/                       architecture, ADRs, threat model, guides
examples/                   example CI config and workflow
tests/benchmarks/           Juice Shop / DVWA benchmark harness
```

## Documentation

- [Architecture](docs/architecture.md)
- [Quickstart](docs/quickstart.md)
- [CI guide](docs/ci-guide.md)
- [Threat model](docs/threat-model.md) and [safety invariants](docs/safety-invariants.md)
- [Architecture decision records](docs/adr/README.md)
- [Benchmarks](tests/benchmarks/README.md)

## License

MIT. See [LICENSE](LICENSE), [TERMS_OF_USE.md](TERMS_OF_USE.md), and
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
