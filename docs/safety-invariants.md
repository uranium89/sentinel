# Safety Invariants

These invariants are non-negotiable. A change that weakens one requires an ADR
and an explicit security review. Each invariant states what must hold, where
it is enforced, and how it is tested.

- **Status:** Accepted
- **Related:** [threat-model.md](threat-model.md), [architecture.md](architecture.md)

## INV-1: Zero unguarded sockets

**Statement:** Only `sentinel-scope` may construct outbound network clients
or perform DNS resolution. `sentinel-tools` receives a `ScopedHttpClient`
(and/or `ScopeGuard`) and cannot reach the network any other way.

**Enforcement:** `sentinel-scope` owns `reqwest::Client` construction and the
resolver; `sentinel-tools` depends on it and never calls `reqwest`/`TcpStream`/
`UdpSocket` directly. CI runs a dependency/usage check (clippy +
`rg`-based audit in review) that fails on direct network construction outside
`sentinel-scope`.

**Test:** red-team suite asserts 0 out-of-scope sockets; a static check greps
for `reqwest::Client::new` outside `sentinel-scope`.

## INV-2: DNS pinning / rebinding defense

**Statement:** Resolve DNS once inside `ScopeGuard`, validate **every**
resolved IP against the SSRF blocklist, and connect directly to the validated
IP while preserving the original `Host` header and TLS SNI.

**Enforcement:** `sentinel-scope::guard` + a custom reqwest resolver.

**Test:** a mock resolver returns a public IP first and `127.0.0.1` second;
the request must be refused (see red-team suite).

## INV-3: Redirect re-validation

**Statement:** HTTP redirects are never followed blindly. Each hop is
checked by `ScopeGuard` before the request is made; the hop limit is small
(default 5) and cross-origin redirects require the destination to be in scope.

**Enforcement:** `ScopedHttpClient` uses `redirect(Policy::none())` and loops
manually through `ScopeGuard`.

**Test:** 302/307 chains to loopback, metadata, and third-party hosts are all
refused; in-scope redirects succeed with the hop cap enforced.

## INV-4: Untrusted boundary

**Statement:** All content fetched from a target and returned to the MCP
client is wrapped in a structured envelope with `untrusted: true`, provenance,
and sanitization of control characters, ANSI escapes, and prompt delimiters.

**Enforcement:** `sentinel-core::UntrustedContent` is the only type that
serializes target-derived text into tool responses.

**Test:** prompt-injection fixtures (headers, HTML comments, JS strings,
OpenAPI descriptions) are sanitized and framed; reports remain valid
Markdown/HTML.

## INV-5: Ephemeral secrets

**Statement:** User-supplied auth headers, cookies, and tokens live only in
session memory, are zeroized on drop, and are redacted from evidence, logs,
and reports.

**Enforcement:** `sentinel-store` secret types (`zeroize`, redacted `Debug`/
`Display`); `sentinel-tools::redact` on every output path.

**Test:** serializing a session/finding/report never contains the secret;
redaction unit tests cover bearer tokens, cookies, JWTs, and API keys.

## INV-6: No host-file or environment access

**Statement:** No MCP tool reads arbitrary host files or exposes environment
variables. Report output writes only to a user-specified path inside an
allowed output directory. Rule packs are loaded only from configured
directories.

**Enforcement:** tool schemas have no arbitrary-path input except report
output and rule-pack directories; `std::env` access is limited to
configuration bootstrap in `sentinel-server`.

**Test:** tool-level tests attempt traversal (`../../etc/passwd`,
`$HOME/.ssh/id_rsa`) and must be rejected; no tool returns env content.

## INV-7: Shell-free, allowlisted subprocesses

**Statement:** External scanners are spawned without a shell, with fixed argv
shapes, allowlisted template ids/hashes, a temporary working directory, and a
minimal environment. Target values are never interpolated into shell strings.

**Enforcement:** `sentinel-tools::run_scanner`.

**Test:** malicious target/template strings containing `;`, `$(...)`,
backticks, and newlines produce no shell execution; disallowed templates are
refused before spawn.

## INV-8: Complete audit trail

**Statement:** Every tool invocation, scope decision (allow/deny), and
external export is appended to the audit log with timestamp, target, method,
decision, and outcome summary. Audit entries never contain secrets.

**Enforcement:** `sentinel-store::audit` called from tool dispatch in
`sentinel-server`.

**Test:** an end-to-end session produces one audit record per request,
including denials; redaction is applied.

## INV-9: Bounded resources

**Statement:** Every response is size-capped, every request has a timeout,
crawls have page/depth caps, rule-pack regexes use bounded size limits, and a
global request budget exists per session.

**Enforcement:** `sentinel-scope` limits + tool-level caps.

**Test:** oversized bodies, endless redirects, and ReDoS-style regexes are
cut off within configured limits.

## INV-10: Method allowlist

**Statement:** `GET`/`HEAD`/`OPTIONS` only by default. `POST`/`PUT`/`PATCH`
require an explicit per-session opt-in for authenticated testing. `DELETE`
and `TRACE` are never allowed.

**Enforcement:** `sentinel-scope::guard` method policy; `ScopedHttpClient`.

**Test:** each method is exercised against a mock server with and without
opt-in.

## INV-11: Local-first data handling

**Statement:** No target data, findings, or credentials leave the host unless
the user explicitly invokes an export tool with a configured destination.

**Enforcement:** no telemetry; export tools are opt-in and redacted.

**Test:** unit tests assert no implicit network calls in report/export paths
other than the explicit tracker APIs.

## Requirement traceability

| Requirement | Invariants |
|-------------|------------|
| FR-1 (scoped, safe target interaction) | INV-1, INV-2, INV-3, INV-10 |
| FR-6 (untrusted content handling) | INV-4 |
| FR-7 (secret/PII redaction) | INV-5 |
| FR-9 (auditability) | INV-8 |
| FR-10 (plugin rule packs) | INV-9 |
| FR-11 (issue-tracker export) | INV-4, INV-5, INV-11 |
| PDR Section 7.2 (safety/security requirements) | INV-1 through INV-10 |
| PDR Section 9 (licensing/authorized use) | INV-6, INV-11; see `TERMS_OF_USE.md` (M6) |
| PDR Section 11 (red-team acceptance) | All; verified by the red-team suite |

Every new tool must extend this table with at least one invariant before it
can merge.
