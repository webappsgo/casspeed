# Testing Rules (PART 29, 30, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never run builds, tests, or binaries directly on the host; never place test data, logs, coverage, or runtime volumes in the checkout.
- Never skip or hide a failing test/lint/security gate, treat compilation as completion, or run the manual binary tier without its documented trigger.
- Never use Make in CI or claim validation that was not actually performed.
- Never ship untranslated strings, missing locale keys, inaccessible UI, broken documentation links, or unvalidated MkDocs changes.

## CRITICAL - ALWAYS DO
- Keep runtime/test artifacts under the project-scoped runs directory and Go caches under the canonical project temp directories.
- Run Phase 1 make test through the Docker Go toolchain and gate wrapper; add regression coverage for new behavior.
- Run Phase 2 integration scripts only when the documented manual trigger applies; use required container/Incus/VM isolation.
- Build MkDocs with strict validation. Publish through each configured docs host; when none answers, link the public repository's docs directory and report `docs host not configured` as an owner follow-up.
- Keep locale registry, catalogs, README language list, and translation guide synchronized.
- Verify all human-readable strings, RTL behavior, keyboard/screen-reader behavior, and WCAG requirements.

## KEY RULES
- Coverage thresholds and the distinction between automatic and manual test tiers are defined in PART 29.
- CI builds only the container platform in its compile gate; release, beta, and devel workflows build the complete declared platform matrix.
- Browser E2E is on demand and Docker-wrapped; use supported page shards for the full registered-page accessibility matrix and keep its artifacts outside the checkout.
- Docs are user/operator/integrator documentation and must describe shipped behavior, not intentions.

## QUICK REFERENCE
Use isolated, bounded checks; report exact commands and results, then verify docs and locales.

---
For complete details, see AI.md PART 29, 30, 31.
