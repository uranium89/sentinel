# Quickstart: from install to first report

Time budget: ~15 minutes. You need a target you are **authorized** to test.

## 0. Authorization (read first)

Only test systems you own or have written permission to test. Sentinel asks
for an attestation (`declared_by`, `basis`, optional `reference`) before it
will open a socket. It performs passive and low-active checks only - no
exploits, brute force, or denial of service.

## 1. Build (3-5 min)

```bash
git clone https://github.com/uranium89/sentinel
cd sentinel
cargo build --manifest-path mcp-server/Cargo.toml -p sentinel-server
```

Binary: `mcp-server/target/debug/sentinel-server`.

## 2. Use it with Claude Code (2 min)

The repository ships `plugin.json`, which points at `skills/` and launches
`sentinel-server` over stdio. Install the plugin from your client (or copy the
repo into your plugin directory), then start an assessment:

> "Run a passive assessment of https://staging.example.com. I own it."

The `web-security-assessment` skill walks through the authorization gate,
`scope_define`, recon, baseline checks, triage, and reporting.

## 3. Use it with a generic MCP client (2 min)

Stdio:

```bash
sentinel-server --transport stdio --data-dir ./sentinel-data
```

HTTP (loopback only by default):

```bash
sentinel-server --transport http --bind 127.0.0.1:8787 --data-dir ./sentinel-data
```

Point your client at `http://127.0.0.1:8787/mcp`.

## 4. First session by hand (5 min)

Tool calls use the MCP JSON-RPC surface, but the flow is:

1. `scope_define` with the attested hosts and authorization basis.
2. `scope_check` on the start URL.
3. `crawl_site` with the start URL.
4. `analyze_headers`, `analyze_cookies`, `tls_inspect`, `fingerprint_tech`.
5. `finding_create` for real issues (with evidence).
6. `report_generate` with `format: "markdown"` and an `output_path` such as
   `reports/assessment.md`.

The report lands inside the session directory
(`<data-dir>/<session>/reports/assessment.md`) with all secrets redacted.

## 5. Docker alternative (2 min)

```bash
docker build -t sentinel .
docker run --rm -i sentinel
```

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `ScopeViolation` | `scope_define` not called, or host not allowed | define scope, check the host pattern |
| `SsrfBlocked` | target resolves to loopback/private/metadata | test a reachable in-scope host; loopback override is only for isolated local benchmarks |
| `BudgetExhausted` | request budget used up | raise `request_budget` in `scope_define` |
| `BrowserUnavailable` | no Chromium | install Chromium or set `SENTINEL_CHROMIUM` |
| `ScannerUnavailable` | Nuclei/ZAP not installed | install the scanner or skip `run_scanner` |
