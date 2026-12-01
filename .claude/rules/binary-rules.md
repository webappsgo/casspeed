# Binary Rules (PART 7, 8, 33)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never build, test, or run project binaries directly on the host; use the prescribed Docker or Incus environment.
- Do not enable CGO or leave debug symbols in release binaries.
- Do not make the client silently use an undocumented server, API, or credential source.

## CRITICAL - ALWAYS DO
- Build static CGO_ENABLED=0 binaries and place local outputs under the canonical project temp output directory.
- Implement the documented server CLI flags, output formats, exit codes, and service interactions exactly.
- Keep client configuration and agent behavior documented, secure, and compatible with the server API contract.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Is CGO allowed? | No; CGO_ENABLED=0 | PART 7 |
| Where do binaries go? | ${PROJECT_TMP_DIR}/go/bin or go/release | PARTS 7, 8 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Debug binary | Unstripped development output |
| Release binary | Stripped platform-specific output |

## QUICK REFERENCE

Use Makefile targets backed by casjaysdev/go:latest; run binaries only in containers or VMs.

---
For complete details, see AI.md PART 7, 8, 33.
