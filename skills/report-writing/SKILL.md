---
name: report-writing
description: Produce a redacted, decision-ready security report from Sentinel session findings using report_generate, with executive summary, severity matrix, per-finding details, and OWASP/CWE mapping. Use at the end of an assessment.
---

# Report Writing

Convert the session's findings into a deliverable that a non-security
stakeholder can act on and an engineer can reproduce.

## Preconditions

- Findings exist in the session (use `finding_list`).
- Triage is done: statuses are `verified`, `false_positive`, `accepted_risk`,
  or `draft` with a note.
- Authorization details are recorded in scope.

## Procedure

1. **Triage first.** Call `finding_list` and review each finding. Use
   `finding_update` to:
   - mark reproduced issues `verified`,
   - downgrade unconfirmed guesses to `draft` or `false_positive`,
   - attach missing evidence.

2. **Write the narrative.** Assemble:
   - **Executive summary** - 3-5 sentences: what was tested, overall risk,
     top issues, and whether remediation is urgent.
   - **Severity matrix** - counts by severity (`critical`, `high`, `medium`,
     `low`, `info`) and by OWASP category.
   - **Per-finding detail** - title, affected URLs, reproduction steps,
     redacted evidence, impact, remediation, references.
   - **Methodology & scope** - hosts, paths, exclusions, depth, limits.
   - **Limitations** - what was not tested, what needs manual verification.

3. **Generate the report.** Call `report_generate`:
   - `format: "markdown"` for the human deliverable,
   - `format: "json"` for the machine-readable copy (schema version 1.0),
   - `include_statuses` to exclude `false_positive` if desired,
   - `output_path` inside the session directory (for example
     `reports/assessment.md`).

   The tool applies redaction automatically; never paste secrets back into
   the file afterwards.

4. **Sanity check.** Open the generated file and confirm:
   - no bearer tokens, cookie values, JWTs, API keys, emails, or SSNs,
   - headings are not broken by target content,
   - every finding has evidence and remediation,
   - counts match the severity matrix.

5. **Summarize in chat.** Report path, finding counts, top three risks, and
   what was skipped. Do not paste the whole report.

## Safety rules

- Reports are derived from hostile input: never remove the escaping or
  redaction the tool applied.
- Do not attach screenshots or files outside the session directory.
- Do not include credentials, full URLs with tokens, or internal IPs of the
  user's host.
- Mark `false_positive` findings explicitly instead of silently deleting
  them.

## Deliverable checklist

- [ ] Executive summary
- [ ] Severity matrix + OWASP/CWE breakdown
- [ ] Per-finding details with redacted evidence
- [ ] Scope, methodology, limitations
- [ ] Markdown and JSON outputs saved under the session directory
- [ ] No secrets in either file
