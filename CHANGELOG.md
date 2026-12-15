# Changelog

All notable changes to Sentinel are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - pending approval

First GA release. Summarizes the M0-M6 deliverables.

### Added

- **M0 - Foundations**
  - Architecture overview and ADRs (Rust/`rmcp` runtime, target clients and
    transports, active-probing boundaries, OSV data sources).
  - Threat model (STRIDE) and 11 testable safety invariants (INV-1..INV-11).
  - Rust Cargo workspace with 5 crates, plugin manifest, and CI quality gates
    (fmt, clippy `-D warnings`, tests, cross-platform builds).
- **M1 - MCP core and scope engine**
  - Domain types: PDR 7.3 finding schema, evidence, scope policy, attestation,
    `UntrustedContent`, structured errors.
  - `ScopeGuard`: host/path allowlists, SSRF blocklist (loopback, RFC1918,
    link-local/cloud metadata, CGNAT, multicast, IPv6 ULA, IPv4-mapped),
    DNS pinning, redirect re-validation, token-bucket rate limits,
    concurrency caps, request budgets, method policy.
  - Resumable session store (atomic writes), finding CRUD with
    `F-0001` ids and fingerprint deduplication, append-only audit log,
    memory-only zeroizing auth store.
  - MCP server over stdio and Streamable HTTP with scope/finding tools.
  - Scoped `http_request` and bounded `crawl_site`.
  - Passive `analyze_headers`, `analyze_cookies`, `tls_inspect`,
    `fingerprint_tech`.
- **M2 - Skills and reporting**
  - `report_generate` with Markdown and versioned JSON, full secret/PII
    redaction, and path confinement.
  - Ten methodology skills covering orchestration, recon, headers/TLS, report
    writing, supply chain, injection/XSS, API security, auth/session, access
    control, and triage.
- **M3 - Advanced recon and scanners**
  - `check_exposed_files` (soft-404 calibration, content validation, redacted
    proofs) and `analyze_js` (endpoints, source maps, redacted secrets, DOM
    sinks).
  - `scan_dependencies` against an embedded OSV cache with SemVer matching and
    optional live OSV refresh.
  - `run_scanner` for Nuclei (safe templates) and ZAP baseline: no shell,
    allowlisted argv, hard timeouts.
  - `browser_session` with CDP request interception bound to `ScopeGuard`.
- **M4 - Targeted review**
  - `probe_reflection` safe canary checks.
  - In-memory auth profiles and OpenAPI/GraphQL schema ingestion.
  - Delta reporting between sessions.
- **M5 - Reporting, CI, rule packs, benchmarks, red team**
  - HTML and SARIF 2.1.0 exporters.
  - Non-interactive `ci` subcommand with deterministic exit codes
    (`0`/`2`/`1`).
  - Plugin-extensible YAML rule packs with ReDoS size limits.
  - Juice Shop/DVWA benchmark harness with precision/recall/completion gates.
  - SSRF and prompt-injection red-team suites wired into CI.
  - Container image (non-root), cross-platform release builds, quickstart and
    CI guides.
- **M6 - GA readiness**
  - `export_issues` for GitHub/Jira (dry-run default, fingerprint dedup,
    redacted payloads).
  - Terms of use, third-party license audit, and `cargo-deny` policy.
  - v1.0.0 release workflow (multi-platform binaries, SHA-256 checksums,
    SBOM) and marketplace submission checklist.

### Security

- All target-derived content is framed as untrusted and sanitized.
- Credentials never touch disk; reports are redacted by construction.
- No weaponized exploits, brute force, or denial of service: passive and
  low-active checks only.

[1.0.0]: https://github.com/uranium89/sentinel/releases/tag/v1.0.0
