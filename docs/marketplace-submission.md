# Marketplace Submission Checklist

Step-by-step checklist for publishing Sentinel v1.0.0 to the plugin
marketplace. Items marked **[TODO]** need assets or a decision from the owner.

## 1. Manifest metadata (`plugin.json`)

- [x] `name`: `sentinel`
- [x] `version`: `1.0.0`
- [x] `description`: one-sentence, user-facing
- [x] `license`: `MIT`
- [x] `author`, `homepage`, `repository`
- [x] `skills`: explicit list of all 10 `skills/*` directories
- [x] `mcpServers.sentinel`: `sentinel-server` over `stdio`
- [ ] **[TODO]** icon (square PNG/SVG, see marketplace asset spec)
- [ ] **[TODO]** screenshots (assessment flow, finding list, report)
- [ ] **[TODO]** confirm whether the marketplace expects `skills` as a
      directory string or an array of paths (both are supported by our
      manifest test)

Validate locally:

```bash
python3 -m json.tool plugin.json > /dev/null
cargo test --manifest-path mcp-server/Cargo.toml -p sentinel-server --test skills_manifest
```

## 2. Documentation

- [x] `README.md` with authorization notice and non-goals
- [x] `docs/quickstart.md` (<15 minutes to first report)
- [x] `docs/ci-guide.md`
- [x] `TERMS_OF_USE.md` (pending owner/counsel sign-off)
- [x] `THIRD_PARTY_LICENSES.md` + `cargo deny check`
- [x] `CHANGELOG.md`

## 3. Release artifacts

- [ ] Merge the `release/39-v1.0.0` PR after human approval.
- [ ] Create tag `v1.0.0` (human decision; never by the agent).
- [ ] Release workflow produces:
  - Linux x86_64, macOS aarch64, Windows x86_64 binaries
  - container image archive
  - SPDX SBOM
  - `SHA256SUMS.txt`
- [ ] Verify the release page and checksums.

## 4. Quality gates before submission

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] Red-team suites (CI)
- [ ] Benchmarks (manual workflow, requires Docker)
- [ ] `cargo deny check`

## 5. Submission

- [ ] Read the current marketplace submission guide (it changes often).
- [ ] Submit the repository/plugin with `plugin.json` at the root.
- [ ] Provide listing copy: short + long description, category
      (security/developer tools), support URL, privacy policy.
- [ ] Privacy policy: data stays local; no telemetry; optional OSV/tracker
      calls are user-configured. **[TODO]** owner to publish a policy page.
- [ ] Respond to reviewer feedback.

## 6. Post-submission

- [ ] Announce in the README and changelog.
- [ ] Monitor issues for install problems.
- [ ] Plan 1.0.x patch releases from `main` via `release/` branches.

## Assets still needed

| Asset | Owner | Status |
|-------|-------|--------|
| Plugin icon | Owner/design | **[TODO]** |
| Screenshots | Owner | **[TODO]** |
| Privacy policy page | Owner/counsel | **[TODO]** |
| Marketplace listing copy | Owner | **[TODO]** |
