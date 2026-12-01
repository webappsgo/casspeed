# Makefile Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not build or test Go code on the host or use Make from CI workflows.
- Do not create secondary Go caches or put outputs in the checkout.
- Do not overlap make invocations for this project.

## CRITICAL - ALWAYS DO
- Provide the documented build, release, beta, Docker, test, dev, clean, and help targets as applicable.
- Run Go targets in casjaysdev/go:latest with CGO disabled and canonical shared project cache/output paths.
- Keep CI command steps independent of Makefile targets and use provider-native workflow commands.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Where are Go caches? | ${PROJECT_TMP_DIR}/go/mod and go/build | PART 26 |
| Does CI call make? | No | PART 26 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| GO_CACHE | Canonical module download cache |
| GO_BUILD | Canonical Go build cache |

## QUICK REFERENCE

Check Make syntax, target behavior, container names, resource limits, and exact temp cleanup.

---
For complete details, see AI.md PART 26.
