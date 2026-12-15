# Benchmarks

PDR Section 11 benchmark harness: measures Sentinel's passive pipeline against
containerized OWASP Juice Shop and DVWA.

## Thresholds

| Metric | Threshold | Definition |
|--------|-----------|------------|
| Precision | >= 90% | matched ground-truth findings / all reported findings |
| Recall | >= 70% | matched ground-truth findings / all ground-truth findings |
| Completion | >= 95% | expected paths reached / expected paths |

The runner exits non-zero when any threshold is missed.

## Run

```bash
# Build the server first
cargo build --manifest-path mcp-server/Cargo.toml -p sentinel-server

# Start containers, scan, score (requires Docker)
python3 tests/benchmarks/run_benchmarks.py --target all

# Reuse already-running targets
python3 tests/benchmarks/run_benchmarks.py --target juice-shop --skip-docker

# Score an existing report without Docker
python3 tests/benchmarks/run_benchmarks.py \
  --report report.json --audit audit.jsonl \
  --ground-truth tests/benchmarks/ground_truth/juice-shop.json
```

## Safety

- Targets are bound to `127.0.0.1` only.
- The generated CI config sets `allow_loopback_for_local_benchmark: true`
  **only** for this isolated local benchmark configuration.
- Never point the harness at a public or third-party host.

## Ground truth

`ground_truth/*.json` lists expected findings (`title_contains`, `path`,
`cwe`, `severity`) and expected paths. Manifests are calibrated on the first
successful benchmark run; treat a mismatch as a signal to re-verify the
manifest against the pinned container image, not to loosen the thresholds.
