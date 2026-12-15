---
name: triage-and-verification
description: Reproduce and triage candidate findings before reporting: re-run minimal confirming checks, score CVSS/severity and confidence, deduplicate, and mark verified or false-positive. Use after a review phase and before report generation.
---

# Triage and Verification

Nothing reaches a report unverified. This skill enforces FR-4.

## Hard rules

1. A `medium`, `high`, or `critical` finding may be marked `verified` **only**
   with a reproducible request/response, TLS, or DOM evidence check.
2. False positives are transitioned with `finding_update` to
   `false_positive` **with a rationale** - never silently dropped.
3. Re-tests stay strictly inside the attested scope (`scope_check`).
4. Never paste secrets into a finding; evidence remains redacted.

## Procedure

### 1. Collect candidates

Call `finding_list` with `status: "draft"` (and repeat for each severity).
Build a work queue ordered by severity (critical first).

### 2. Reproduce the minimal confirming check

For each `medium`+ finding, re-run the *smallest* check that demonstrates the
issue:

| Finding type | Confirming check |
|--------------|------------------|
| Missing/weak header | `analyze_headers` on the affected URL |
| Cookie flag issue | `analyze_cookies` on the affected URL |
| TLS issue | `tls_inspect` |
| Reflection / XSS candidate | `probe_reflection` with the same parameter and `check_encoding: true` |
| Exposed file | `check_exposed_files` with `paths: ["<path>"]` |
| Vulnerable dependency | `scan_dependencies` with the same library/version |
| DOM sink | `browser_session` (`navigate` + `extract_dom`) |
| Access control / API | `http_request` with the same two roles |

Record the outcome in the finding via `finding_update`
(`add_evidence`):

- **Reproduced** -> `status: verified`, `confidence: high`.
- **Intermittent** -> keep `draft`, `confidence: medium`, note conditions.
- **Not reproduced** -> `false_positive` (or `draft` if the environment may
  differ), with a rationale in `description`.

### 3. Score severity and confidence

Assign the CVSS vector (v3.1 or v4.0) in the finding description, for example:

`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`

Then set severity from the score (0.0 info, 0.1-3.9 low, 4.0-6.9 medium,
7.0-8.9 high, 9.0-10.0 critical) and `confidence`:

- `high`: deterministic reproduction with evidence.
- `medium`: strong indicator, environment-dependent.
- `low`: heuristic or single observation.

### 4. Deduplicate

Compare fingerprints and titles across findings. The same root cause on many
URLs is one finding with multiple `affected` entries. Merge by updating the
canonical finding and marking the duplicates `false_positive` with
"duplicate of F-XXXX".

### 5. Final state check

Call `finding_list` and confirm every finding is `verified`,
`false_positive`, `accepted_risk`, or `draft` with a written reason. Hand the
verified set to `report-writing`.

## Tool reference

| Tool | Use |
|------|-----|
| `finding_list` | Queue and final state |
| `finding_update` | Status, severity, confidence, evidence |
| `http_request` | Reproduce HTTP behavior |
| `analyze_headers` / `analyze_cookies` / `tls_inspect` | Re-check baseline issues |
| `probe_reflection` | Re-check reflection candidates |
| `check_exposed_files` | Re-check a single path |
| `scan_dependencies` | Re-check a library advisory |
| `browser_session` | Rendered-DOM confirmation |
| `scope_check` | Confirm the re-test target is in scope |

## Stop conditions

- The re-test target is out of scope -> do not test; mark the finding `draft`
  with a note.
- Budget exhausted -> stop and report how many findings remain untriaged.
- A re-test would mutate target state -> refuse.

## Exit criteria

No `medium`+ finding is left `draft` without a documented reason; duplicates
are merged; the report has only verified or explicitly accepted findings.
