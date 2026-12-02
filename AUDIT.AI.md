# AI.md Alignment Audit

## Findings

- [ ] `.claude/rules/*.md` are dated 2026-11-30 while AI.md was updated 2026-12-02; PART 0 requires regenerating every rule file after an AI.md update. Review and regenerate all 14 rule files from the current PART assignments.
- [ ] Root `binaries/` contains ignored compiled release executables (about 380 MB), contrary to AI.md PART 29, which requires local binaries under `$PROJECT_TMP_DIR/go/`. Audit instructions say to flag forbidden generated directories and not delete them without user confirmation.
- [ ] `.claude/settings.json` is absent although the AI.md project structure and settings section specify committed team settings for this Claude-configured project. Confirm whether the settings section requires the shared file when `.claude/` is present, then add the project-specific Go/Docker restrictions and required safeguards if so.

The registered-page browser conformance suite failed in the first 1/16 shard on 2026-12-01. The shard covered `/debug/components`, selected public/admin/user pages, and error pages across 14 viewport sizes and dark/light themes. A rerun after the first shared-shell accessibility edits still failed: 3,895 undersized links, 2,495 unnamed links, 1,884 contrast violations, and 1,823 text/interactive overlaps were reported in the collected output.

- [ ] Shared and gallery touch targets are below the AI.md minimum. The run reported 24,873 undersized targets in the test output.
- [ ] Text and interactive elements overlap. The run reported 6,636 layout overlaps.
- [ ] Interactive elements lack accessible names. The run reported 2,258 unnamed elements.
- [ ] Text color contrast fails WCAG AA. Axe reported 1,775 color-contrast violations.
- [ ] Raw translation/configuration keys are visible. The run reported 225 occurrences.
- [ ] Content overflows the viewport. The run reported 292 elements outside the viewport and 25 horizontal document overflows.
- [ ] Gallery components are missing required state/theme/direction examples; the run also reported duplicate visible headings.
- [ ] The mobile navigation uses a prohibited `aria-label` on a `label` element and fails the target-size check.
- [ ] Unknown-route and debug error pages can be intercepted by earlier network/rate-limit middleware and return plain text without a document title or language. The error-shell middleware is now registered as the outermost router middleware; the focused unknown-route E2E test passes after this correction.
- [ ] Repeated E2E asset requests caused the test container to exceed its configured rate limit and auto-block its own bridge IP. The isolated E2E config now raises its request budget and disables automatic IP blocks; production defaults are unchanged.

## Verification

- `make test E2E_ONLY=1` initially timed out because the test waited indefinitely for `<main>` on an unthemed unknown-route 404.
- `make test E2E_ONLY=1` with the first 1/16 registered-page shard completed in 185 seconds after adding a themed browser 404 and bounded navigation; it failed the accessibility/layout findings above.
- `make test E2E_ONLY=1` with `CASSPEED_E2E_TEST_REGEX=^TestUnknownRouteRendersThemedNotFoundPage$` passed after moving the error-shell middleware outward.
- The complete conformance matrix and remaining E2E groups are still outstanding.
