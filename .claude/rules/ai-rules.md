# AI Rules (PART 0, 1, 37)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never modify AI.md; it is the read-only implementation authority. Do not guess, skip a requirement, or treat existing code as evidence that behavior is correct.
- Never leave stubs, placeholder pages, production TODOs, commented-out code, or incomplete features.
- Never run Go builds, tests, or project binaries on the host; use the prescribed isolated toolchain.
- Never weaken authentication, validation, rate limits, privacy, or another security control for convenience.

## CRITICAL - ALWAYS DO
- Before every change, search and read the current spec, implementation, tests, and every project location that states the same topic; inventory the topic, update all applicable sources, then search again.
- Walk every current AI.md PART line by line when auditing; record checked requirements and follow cross-references without skipping ahead.
- Read the complete relevant PART and its cross-references before implementing; return to the original requirement after each cross-reference.
- Treat IDEA.md as product scope and SPEC.md as explicit project overrides; implement every mandatory and activated optional requirement.
- Read project task lists, preserve existing work, and track unfinished implementation in TODO.AI.md; AI.md template defects belong only in the user-designated template issue list.
- Re-read the relevant AI.md section whenever the user updates the spec during work.
- Add tests and update matching docs for behavior changes; verify the full flow, not only compilation or a green unit-test run.

## KEY RULES
- Fix findings directly. Use AUDIT.AI.md only for an explicit audit with more than five findings, and remove it when all findings are resolved.
- Keep source and docs within the project; keep runtime, test, cache, and build artifacts in the project-scoped OS temp root.
- Report checks only when they were actually run and passed; never claim completion while required work or CI remains.

## QUICK REFERENCE
Follow the current AI.md PART, then its dependencies, tests, docs, and completion checklist.

---
For complete details, see AI.md PART 0, 1, 37.
