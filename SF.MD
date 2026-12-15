You are working in this repository. Your task is to work through all open GitHub issues
in dependency order, implementing each one following GitOps practices.

## Branch types
Choose the branch prefix from the issue's labels, title, and content:

| Issue type                          | Branch prefix | Commit type | Merge permission    |
|-------------------------------------|---------------|-------------|---------------------|
| New feature or enhancement          | `feat/`       | `feat`      | Agent (after CI)    |
| Defect or regression                | `bug/`        | `fix`       | Agent (after CI)    |
| Urgent production fix               | `hotfix/`     | `fix`       | Agent (after CI)    |
| CI/CD pipeline, workflows           | `ci/`         | `ci`        | Agent (after CI)    |
| Build system, dependencies          | `build/`      | `build`     | Agent (after CI)    |
| Infrastructure / deployment config  | `infra/`      | `chore`     | Agent (after CI)    |
| Refactor without behavior change    | `refactor/`   | `refactor`  | Agent (after CI)    |
| Performance improvement             | `perf/`       | `perf`      | Agent (after CI)    |
| Tests only                          | `test/`       | `test`      | Agent (after CI)    |
| Documentation                       | `docs/`       | `docs`      | Agent (after CI)    |
| Maintenance / anything else         | `chore/`      | `chore`     | Agent (after CI)    |
| Release prep, versioning, changelog | `release/`    | `chore`     | HUMAN APPROVAL ONLY |

If an issue fits more than one type, pick the primary intent. If it fits none, use
`chore/` and flag it in the plan.

## Step 1: Discover and plan
1. List all open issues (e.g. `gh issue list --state open --limit 200 --json number,title,body,labels`).
2. For each issue, identify dependencies: explicit references ("blocked by #12",
   "depends on #5"), task lists, linked issues, and implicit dependencies
   (shared code, schema, pipeline, or API changes).
3. Classify each issue using the branch types table above.
4. Build a dependency graph and produce an ordered execution plan: issues with no
   dependencies first, and no issue before its blockers. Flag any cycles or
   ambiguities and ask me before proceeding.
5. Show me the plan (issue number, type, proposed branch name, dependencies, who
   merges) and wait for my approval before implementing anything.

## Step 2: Implement one issue at a time (GitOps workflow)
For each issue in order:
1. Sync with the main branch and create a branch: `<type>/<issue-number>-<short-slug>`
   (e.g. `feat/12-token-refresh`, `bug/34-null-user-crash`, `release/50-v1-2-0`).
2. Implement the change, keeping scope limited to that issue.
3. Add or update tests where applicable, and run the linter and test suite locally.
   Fix failures.
4. Update any declarative config the change affects (manifests, Helm charts,
   Terraform, CI/CD pipelines). Git is the single source of truth, so make no manual
   or out-of-band changes to environments.
5. Commit with Conventional Commits using the commit type from the table and
   reference the issue (e.g. `ci: add lint workflow (#41)`).
6. Push the branch and open a pull request that includes `Closes #<number>`, a summary
   of changes, how it was tested, and any deployment notes.
7. Wait for all required CI checks to pass, then merge according to the rules below.
8. Once merged and the GitOps controller (e.g. Argo CD / Flux) has reconciled, confirm
   the issue is closed, then move to the next one.

## Merge rules
- Non-release branches (everything except `release/`): the agent may merge its own PR
  once all required CI checks pass and there are no unresolved review comments. Use
  the repository's standard merge method (e.g. squash) and delete the branch after.
- `release/` branches: the agent must NOT merge. Open the PR, request my review, post
  a summary of what is being released, and stop until I explicitly approve. Only merge
  after a human approval is recorded on the PR (or I tell you in chat to merge).
- Never push directly to main, never force-push, and never bypass branch protection or
  required checks under any circumstances.
- Never tag or publish a release unless the issue explicitly says to and I approve.
- If CI fails and you cannot fix it within scope, do not merge: comment on the PR and
  report it to me.

## Rules
- Never start an issue until all its dependencies are merged.
- Branch names must always follow `<type>/<issue-number>-<short-slug>` using a type
  from the table.
- If an issue is unclear, blocked, or too large, comment on it, skip it, and report it to me.
- While waiting on a release approval, you may continue with other issues that do not
  depend on that release.
- After each issue, give a short status: done, in progress, awaiting approval, blocked,
  remaining.
- At the end, summarize all PRs, skipped issues, pending approvals, and follow-up work.