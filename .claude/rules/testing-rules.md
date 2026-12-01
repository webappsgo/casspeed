# Testing Rules (PART 29, 30, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not run Go build/test/binary commands on the host or skip a failing gate.
- Do not claim a build proves product completeness or omit regression coverage for new behavior.
- Do not leave untranslated UI text, invalid locale catalogs, broken docs links, or undocumented feature changes.

## CRITICAL - ALWAYS DO
- Run Phase 1 `make test` through the specified Docker toolchain; use manual Phase 2 scripts only for their documented trigger and tier.
- Meet the required coverage gate and test errors, security bypasses, ownership boundaries, and no-JavaScript behavior.
- Build ReadTheDocs with strict validation and keep every supported locale synchronized using human-readable translations.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What is the automatic test phase? | Phase 1: make test | PART 29 |
| When is Phase 2 run? | Manual binary validation when requested by its trigger phrases | PART 29 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Phase 1 | Docker toolchain lint, vulnerability, unit-test, and coverage gate |
| Phase 2 | Explicit binary/runtime validation tier |

## QUICK REFERENCE

Use the wrapper for direct test/lint commands; only the primary agent runs validation and reports actual output.

---
For complete details, see AI.md PART 29, 30, 31.
