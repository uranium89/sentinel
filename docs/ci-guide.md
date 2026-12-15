# CI Guide

Run Sentinel non-interactively in a pipeline and fail the build when findings
reach a severity threshold.

## Prerequisites

- An attested, authorized target (staging or preview URL recommended).
- `sentinel-server` built: `cargo build --manifest-path mcp-server/Cargo.toml -p sentinel-server`.
- A `sentinel-ci.yaml` committed to the repo.

## Configuration

Start from [`examples/sentinel-ci.yaml`](../examples/sentinel-ci.yaml):

```yaml
start_url: https://staging.example.com/
data_dir: .sentinel
session_id: ci
scope:
  allowed_hosts: [staging.example.com, "*.staging.example.com"]
  allowed_paths: [/]
  excluded_paths: [/logout]
  rate_limit_rps: 5.0
  max_concurrency: 4
  request_budget: 200
  allow_destructive_methods: false
  allow_loopback_for_local_benchmark: false
  attestation:
    declared_by: CI pipeline
    basis: written_permission
    reference: TICKET-123
    attested_at: 2026-06-01T00:00:00Z
crawl:
  max_depth: 2
  max_pages: 50
checks:
  exposed_files: true
  fingerprint: true
  tls: true
```

`basis` is one of `owner`, `written_permission`, or `bug_bounty_program`.
`allow_loopback_for_local_benchmark` must stay `false` except for isolated
local benchmarks (see `tests/benchmarks/`).

## Run

```bash
sentinel-server ci \
  --config sentinel-ci.yaml \
  --fail-on high \
  --format sarif \
  --out sentinel.sarif
```

Options:

| Flag | Meaning | Default |
|------|---------|---------|
| `--config` | CI config path | required |
| `--fail-on` | `info`, `low`, `medium`, `high`, `critical` | `high` |
| `--format` | `sarif`, `json`, `markdown`, `html` | `sarif` |
| `--out` | Report path (workspace or session dir) | stdout |
| `--data-dir` | Override session data dir | config / `SENTINEL_DATA_DIR` |
| `--session` | Override session id | config / `ci` |
| `--rules-dir` | Extra YAML rule packs | `mcp-server/rules/packs` |

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Run completed, no finding at/above `--fail-on` |
| `2` | Run completed, at least one finding at/above `--fail-on` |
| `1` | Runtime, configuration, or scope error |

The code is deterministic: a clean target exits `0`, a policy violation exits
`2`, and a broken config/scope exits `1`.

## GitHub Actions

[`examples/github-action-ci.yml`](../examples/github-action-ci.yml):

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - run: cargo build --release --manifest-path mcp-server/Cargo.toml -p sentinel-server
  - run: ./mcp-server/target/release/sentinel-server ci --config sentinel-ci.yaml --fail-on high --format sarif --out sentinel.sarif
  - if: always()
    uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: sentinel.sarif
```

SARIF results carry `ruleId` (CWE or category), `level`
(`error`/`warning`/`note`), fingerprints for deduplication, and CWE/OWASP
properties.

## Custom rule packs

```bash
sentinel-server ci --config sentinel-ci.yaml --rules-dir ./my-rule-packs
```

Packs are YAML files with `name`, `version`, and `rules`. Each rule needs
exactly one matcher shape:

```yaml
name: my-pack
version: "1.0"
rules:
  - id: HDR-100
    title: Debug header exposed
    header: x-debug
    severity: medium
    cwe: CWE-200
    remediation: Remove the header in production.
```

Regexes are compiled with a 1 MiB size limit to prevent ReDoS; path rules must
be relative and are fetched only through the scope guard.

## Output paths

Reports may be written only inside the active session directory or the
workspace (current working directory). Anything else is rejected with
`InvalidInput` - this prevents a compromised config from writing to arbitrary
host locations.

## Safety notes

- CI mode still enforces `ScopeGuard`, rate limits, and the request budget.
- Secrets are never printed: reports are redacted, and auth material only lives
  in memory.
- Do not commit real credentials; use the in-memory auth profiles from the MCP
  session instead.
