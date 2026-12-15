Create a Milestone, Epic, and Issues about [TOPIC] for the [PROJECT / TECH STACK] repository.
Each issue must be detailed enough that a junior developer (or a coding agent) can implement it
without asking questions.

## 1. Milestone
- Name: "M[N] - [Title]"
- 2-3 sentence summary of what ships when it's done

## 2. Epic
- Goal and scope of the whole epic
- List of child issues in dependency order

## 3. Issues
For each issue, use this exact template:

**Title:** [Action verb] + [what], concise

**Epic:** #[epic number]

## Goal
One short paragraph: what is replaced or added, and the expected end result.

## Read These Existing Files First
- Bullet list of real file paths the developer must read before coding
- Add a short note for any file with a constraint (e.g., "important: X can only reference Y")

## Architecture & Safety Rules (Must-Follow)
Numbered rules covering:
1. Project/layer boundaries (what must not reference what)
2. Security rules (e.g., no tokens or secrets in browser storage or URLs)
3. Auth/data-handling rules
4. Build gates (warnings as errors, formatting, lint)

## Step-by-Step Implementation Plan
### Step 1: [Name] (`ProjectName`)
- Exact file path to create or edit
- Class/method/endpoint signatures, e.g. `GET /api/x?q={query}`
- Behavior notes (limits, tenant scoping, what must never be returned)

### Step 2, 3, ... (same format, ordered so each step builds on the previous)

### Final Step: Tests
- Exact test file path
- Specific cases to verify (happy path, permissions, tenant isolation, edge cases)

## Acceptance Criteria
- [ ] Checkbox list, each item observable and testable
- [ ] Last item: build, test, and format commands pass with 0 warnings

## Metadata
- Labels: area, type, priority (p1-must / p2-should), size (s/m/l), "copilot-ready"
- Milestone: [name]
- Dependencies: issues that must be done first

## Rules for the output
- Use real file paths and names from the repo; if unknown, mark them as [CONFIRM PATH]
- Keep each issue to a size one developer can finish in 1-3 days; split anything larger
- Use plain language and explain any project-specific term the first time it appears
- Output in GitHub-flavored Markdown, ready to paste into a GitHub issue