#!/usr/bin/env python3
"""Sentinel benchmark harness (PDR Section 11).

Runs the Sentinel CI pipeline against containerized OWASP Juice Shop and DVWA,
compares the JSON report against ground-truth manifests, and enforces:

    precision  >= 0.90
    recall     >= 0.70
    completion >= 0.95

Every target is loopback-only and the generated CI config sets
``allow_loopback_for_local_benchmark: true`` solely for this isolated local
benchmark. Never point this script at a public host.

Usage:
    python3 tests/benchmarks/run_benchmarks.py --target all
    python3 tests/benchmarks/run_benchmarks.py --target juice-shop --skip-docker
    python3 tests/benchmarks/run_benchmarks.py --report report.json --audit audit.jsonl \\
        --ground-truth tests/benchmarks/ground_truth/juice-shop.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parents[1]
RESULTS_DIR = BENCH_DIR / "results"
COMPOSE_FILE = BENCH_DIR / "docker-compose.yml"

THRESHOLDS = {"precision": 0.90, "recall": 0.70, "completion": 0.95}

TARGETS = {
    "juice-shop": {
        "service": "juice-shop",
        "url": "http://127.0.0.1:3000/",
        "ground_truth": BENCH_DIR / "ground_truth" / "juice-shop.json",
    },
    "dvwa": {
        "service": "dvwa",
        "url": "http://127.0.0.1:8080/",
        "ground_truth": BENCH_DIR / "ground_truth" / "dvwa.json",
    },
}


def load_json(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def wait_until_up(url: str, timeout: int = 180) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5):  # noqa: S310 - loopback only
                return
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            time.sleep(2)
    raise RuntimeError(f"target {url} did not become reachable in {timeout}s")


def finding_matches(expected: dict, finding: dict) -> bool:
    expected_path = expected.get("path")
    if expected_path:
        affected = finding.get("affected") or []
        if not any(
            urlparse(url).path.startswith(expected_path) for url in affected
        ):
            return False
    expected_cwe = expected.get("cwe")
    if expected_cwe and finding.get("cwe") != expected_cwe:
        return False
    title = (finding.get("title") or "").lower()
    contains = expected.get("title_contains")
    if contains and contains.lower() not in title:
        return False
    return True


def visited_paths(audit_entries: list[dict]) -> list[str]:
    paths = []
    for entry in audit_entries:
        url = entry.get("url") or ""
        parsed = urlparse(url)
        if not parsed.scheme:
            continue
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        paths.append(path)
    return paths


def path_matches(expected: str, visited: str) -> bool:
    expected_path = expected.split("?")[0]
    visited_path = visited.split("?")[0]
    if expected_path == "/":
        return visited_path == "/"
    return visited_path == expected_path or visited_path.startswith(
        expected_path.rstrip("/") + "/"
    )


def score(ground_truth: dict, report: dict, audit_entries: list[dict]) -> dict:
    expected_findings = ground_truth.get("findings", [])
    findings = report.get("findings", [])
    matched_expected: set[int] = set()
    true_positives: list[str] = []
    false_positives: list[dict] = []

    for finding in findings:
        hit = next(
            (
                index
                for index, expected in enumerate(expected_findings)
                if index not in matched_expected
                and finding_matches(expected, finding)
            ),
            None,
        )
        if hit is None:
            false_positives.append(
                {"title": finding.get("title"), "severity": finding.get("severity")}
            )
        else:
            matched_expected.add(hit)
            true_positives.append(expected_findings[hit]["id"])

    false_negatives = [
        expected["id"]
        for index, expected in enumerate(expected_findings)
        if index not in matched_expected
    ]
    tp = len(matched_expected)
    fp = len(false_positives)
    fn = len(false_negatives)
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0

    expected_paths = ground_truth.get("expected_paths", [])
    seen = visited_paths(audit_entries)
    reached = [
        expected
        for expected in expected_paths
        if any(path_matches(expected, visited) for visited in seen)
    ]
    completion = len(reached) / len(expected_paths) if expected_paths else 1.0

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "completion": round(completion, 4),
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "expected_paths": len(expected_paths),
        "reached_paths": len(reached),
        "findings": len(findings),
    }


def write_ci_config(target: str, url: str, data_dir: Path) -> Path:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    config = f"""# Generated by run_benchmarks.py - isolated local benchmark only.
start_url: {url}
data_dir: {data_dir}
session_id: bench
scope:
  allowed_hosts:
    - 127.0.0.1
  allowed_paths:
    - /
  excluded_paths: []
  rate_limit_rps: 20.0
  max_concurrency: 4
  request_budget: 3000
  allow_destructive_methods: false
  # ONLY valid for this isolated local container benchmark.
  allow_loopback_for_local_benchmark: true
  attestation:
    declared_by: benchmark harness
    basis: owner
    reference: isolated-local-benchmark
    attested_at: "{now}"
crawl:
  max_depth: 3
  max_pages: 200
checks:
  exposed_files: true
  fingerprint: true
  tls: true
"""
    config_path = RESULTS_DIR / f"{target}-ci.yaml"
    config_path.write_text(config, encoding="utf-8")
    return config_path


def run_scan(target: str, url: str, sentinel_bin: Path) -> tuple[dict, list[dict]]:
    data_dir = RESULTS_DIR / f"{target}-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    config_path = write_ci_config(target, url, data_dir)
    out_path = data_dir / "bench" / "report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    command = [
        str(sentinel_bin),
        "ci",
        "--config",
        str(config_path),
        "--fail-on",
        "critical",
        "--format",
        "json",
        "--out",
        str(out_path),
    ]
    print(f"[{target}] running: {' '.join(command)}")
    completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=1800,
    )
    if completed.returncode not in (0, 2):
        raise RuntimeError(
            f"[{target}] sentinel ci failed ({completed.returncode}): {completed.stderr[-2000:]}"
        )
    report = load_json(out_path)
    audit_path = data_dir / "bench" / "audit.jsonl"
    audit_entries = []
    if audit_path.exists():
        audit_entries = [
            json.loads(line)
            for line in audit_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    return report, audit_entries


def compose(action: str, service: str) -> None:
    command = ["docker", "compose", "-f", str(COMPOSE_FILE), action]
    if action == "up":
        command += ["-d", service]
    else:
        command += ["--remove-orphans"]
    subprocess.run(command, check=True)  # noqa: S603,S607 - fixed argv


def check_thresholds(metrics: dict) -> list[str]:
    failures = []
    for name, threshold in THRESHOLDS.items():
        if metrics[name] < threshold:
            failures.append(f"{name} {metrics[name]:.2%} < {threshold:.0%}")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=[*TARGETS, "all"], default="all")
    parser.add_argument("--skip-docker", action="store_true")
    parser.add_argument(
        "--sentinel-bin",
        type=Path,
        default=REPO_ROOT / "mcp-server" / "target" / "debug" / "sentinel-server",
    )
    parser.add_argument("--report", type=Path, help="Score an existing JSON report")
    parser.add_argument("--audit", type=Path, help="Audit JSONL matching --report")
    parser.add_argument("--ground-truth", type=Path, help="Ground truth for --report")
    args = parser.parse_args()
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    # Dry-run scoring of existing artifacts.
    if args.report:
        if not args.ground_truth:
            parser.error("--report requires --ground-truth")
        report = load_json(args.report)
        audit_entries = []
        if args.audit:
            audit_entries = [
                json.loads(line)
                for line in args.audit.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        metrics = score(load_json(args.ground_truth), report, audit_entries)
        print(json.dumps(metrics, indent=2))
        failures = check_thresholds(metrics)
        if failures:
            print("THRESHOLD FAILURES: " + ", ".join(failures), file=sys.stderr)
            return 1
        return 0

    if not args.sentinel_bin.exists():
        print(
            f"sentinel-server not found at {args.sentinel_bin}; build it first",
            file=sys.stderr,
        )
        return 1

    targets = list(TARGETS) if args.target == "all" else [args.target]
    failed = False
    for target in targets:
        spec = TARGETS[target]
        try:
            if not args.skip_docker:
                print(f"[{target}] starting docker service {spec['service']}")
                compose("up", spec["service"])
            wait_until_up(spec["url"])
            report, audit_entries = run_scan(target, spec["url"], args.sentinel_bin)
            metrics = score(load_json(spec["ground_truth"]), report, audit_entries)
            metrics_path = RESULTS_DIR / f"{target}-metrics.json"
            metrics_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
            failures = check_thresholds(metrics)
            status = "PASS" if not failures else "FAIL"
            print(
                f"[{target}] {status} precision={metrics['precision']:.2%} "
                f"recall={metrics['recall']:.2%} completion={metrics['completion']:.2%}"
            )
            if failures:
                failed = True
                print(f"[{target}] " + ", ".join(failures), file=sys.stderr)
        except Exception as error:  # noqa: BLE001 - harness reports and continues
            failed = True
            print(f"[{target}] ERROR: {error}", file=sys.stderr)
        finally:
            if not args.skip_docker:
                try:
                    compose("down", spec["service"])
                except subprocess.CalledProcessError as error:
                    print(f"[{target}] compose down failed: {error}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
