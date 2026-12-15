# ADR 0003: v1 active-probing boundaries

- **Status:** Accepted
- **Date:** 2026-06-01
- **Resolves:** PDR Open Question #3 (v1 active-probe scope)

## Context

Active testing finds more than passive review, but an autonomous agent with a
network tool can cause damage: destructive requests, injection payloads that
persist server-side, or traffic that looks like an attack to third parties.
Sentinel must be useful for real engagements while staying inside the
"authorized, non-destructive" promise.

## Decision

v1 performs only **low-active** checks:

- **Safe reflection canaries** (`probe_reflection`): alphanumeric canary
  strings such as `sentinelCanary7f3a9c` sent as query/body/header values to
  detect reflected input. No browser-executed XSS payloads, no HTML-breaking
  payloads, no `alert()` proofs.
- **Curated scanner templates**: Nuclei templates from an allowlist that are
  classified as detection-only (no fuzzing, no brute force, no exploit
  templates), and OWASP ZAP baseline (passive rules only).
- **Bounded crawling**: same-origin links only, depth/page limits, robots.txt
  respected by default.
- **Passive analysis** of headers, cookies, TLS, exposed files, JS, and
  dependency versions.

Deferred to a future major version (not v1):

- SQL injection, command injection, or SSTI exploitation
- Authentication bypass attempts or IDOR fuzzing beyond documented,
  unauthenticated route enumeration
- File upload abuse, deserialization gadgets, or any payload intended to
  execute code
- Any check that writes, deletes, or mutates target state

Every request method is restricted to `GET`/`HEAD`/`OPTIONS` by default;
`POST`/`PUT`/`PATCH` require an explicit per-session opt-in for authenticated
API testing, and `DELETE` is never allowed.

## Consequences

- Findings that need exploitation are reported as "candidate" with evidence
  and a manual-verification note.
- `probe_reflection` is limited to canary detection and never claims an XSS
  finding without a separate, human-verified step.
- Scanner unions are allowlisted by template id and hash.

## Alternatives considered

- **Full active scanning:** rejected for safety, legal exposure, and noisy
  false positives.
- **Passive only:** rejected because it misses the most common real-world
  classes (reflected input, exposed admin paths).
