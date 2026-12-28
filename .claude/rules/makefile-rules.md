# Makefile Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never call make in CI workflows; CI uses explicit provider-native commands and inline environment values.
- Never invoke overlapping Make targets for one project when either can run Make.
- Never build or test Go on the host, use a private alternate cache, or put generated output in the checkout.
- Never use stale/hardcoded project variables when IDEA.md or the Git remote defines them.

## CRITICAL - ALWAYS DO
- Provide every applicable documented target (build, release variants, Docker, test, dev, clean, help) with correct behavior.
- Run Go targets in casjaysdev/go:latest with CGO_ENABLED=0 and the canonical project cache/output mounts.
- Declare cache paths consistently and create them before mounting; keep container names, memory limits, and temp paths project-scoped.
- Keep release/version/build metadata consistent with release.txt, Git metadata, and required linker variables.

## KEY RULES
- Makefile behavior is for local development; CI must not depend on it.
- Persistent Go outputs use `$PROJECT_TMP_DIR/go/bin` and `$PROJECT_TMP_DIR/go/release`; run-specific output belongs under `$PROJECT_TMP_DIR/runs/{run-id}`.
- Run one Make invocation at a time per project.

## QUICK REFERENCE
This is a summary only; re-read the live named AI.md PART before making a change.
Check target completeness, shell paths, variable hygiene, cache mounts, resource names, and cleanup.

---
For complete details, see AI.md PART 26.
