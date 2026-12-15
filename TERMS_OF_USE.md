# Terms of Use

**Status: DRAFT - requires owner and legal-counsel sign-off before GA.**
This document is not legal advice.

Sentinel is a security-assessment toolkit for AI agents. By using it you agree
to these terms.

## 1. Authorized testing only

You may use Sentinel only against systems that you:

- own, or
- have **written permission** to test (a signed engagement, a bug-bounty
  program scope, or an equivalent authorization), or
- operate as part of an authorized exercise.

Before any network tool runs, the session must record an authorization
attestation. This maps directly to the `scope_define` tool inputs:

| Attestation field | `scope_define` input | Meaning |
|---|---|---|
| Declarant | `declared_by` | Who asserts authorization |
| Basis | `basis` (`owner`, `written_permission`, `bug_bounty_program`) | Why testing is authorized |
| Reference | `reference` (optional) | Ticket, program URL, or authorization id |

You are responsible for the accuracy of the attestation and for staying
inside the attested `allowed_hosts` / `allowed_paths`.

## 2. Prohibited uses

Do not use Sentinel to:

- exploit, weaponize, or persist access in any system;
- brute force, spray, or guess credentials;
- perform denial-of-service, stress, or load testing;
- scan, probe, or pivot to hosts that are not attested and in scope;
- evade detection, hide activity, or falsify the audit log;
- target critical infrastructure, medical devices, or other systems where a
  failure could endanger people;
- violate any law or third-party terms.

Sentinel is designed to make several of these technically difficult (scope
guard, method allowlist, rate limits, no shell, passive-first tooling), but the
responsibility remains yours.

## 3. What Sentinel is not

Sentinel performs passive and low-active checks only. Findings are
**best-effort** and may be incomplete or wrong; they require human validation.
Nothing in a report is a guarantee that a system is secure or vulnerable.

## 4. No warranty

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. See [LICENSE](LICENSE).

## 5. Limitation of liability

TO THE MAXIMUM EXTENT PERMITTED BY LAW, THE AUTHORS AND CONTRIBUTORS ARE NOT
LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY ARISING FROM THE USE OF THE
SOFTWARE OR FROM TESTING ACTIVITY CONDUCTED WITH IT, INCLUDING UNAUTHORIZED
TESTING. See [LICENSE](LICENSE).

## 6. Data handling and privacy

- Sentinel is local-first: findings, evidence, and audit logs stay on your
  host unless you explicitly export them.
- Credentials supplied to auth profiles are kept in memory only and are
  zeroized when dropped.
- Reports are redacted, but may still contain sensitive target information.
  You are responsible for storing and sharing them appropriately.
- Optional external calls (OSV, issue-tracker export) go only to the
  configured service and never to target hosts.

## 7. Third-party components

Wrapped tools (Nuclei, OWASP ZAP, Chromium) and Rust dependencies are governed
by their own licenses and terms; see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
You must comply with them, including OWASP ZAP's and Chromium's usage terms.

## 8. Responsible disclosure

If you find a vulnerability, report it to the system owner promptly and do not
publish details before coordinated disclosure. Do not retain any data you were
not authorized to access.

## 9. Changes

These terms may change with the project. The current version is always in the
repository; continued use after a change means acceptance.

---

**Sign-off checklist (owner/counsel):**

- [ ] Attestation wording matches `scope_define` prompts and `docs/safety-invariants.md`.
- [ ] Liability cap and governing law added if required.
- [ ] Export-control / sanctions review.
- [ ] Marketplace terms cross-referenced before listing.
