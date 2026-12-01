# CI/CD Rules (PART 28)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not use Dependabot, unpinned third-party actions, unpinned provider images, or inline package installation.
- Do not let CI call make, commit generated artifacts, or use alternate Go cache roots.
- Do not report completion before checking the real provider CI result after push.

## CRITICAL - ALWAYS DO
- Keep GitHub, GitLab, Gitea, Forgejo, and Jenkins workflows aligned on test, lint, vulnerability, secret-scan, and build gates.
- Use the canonical project temp cache and output paths in every CI environment and mount them into containers.
- Use Renovate, provider CLIs, pinned actions/images, secure permissions, and tag ownership checks as documented.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Which dependency updater is allowed? | Renovate | PART 28 |
| Which paths hold CI Go caches? | ${PROJECT_TMP_DIR}/go/mod and go/build | PART 28 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Provider workflow | CI definition for GitHub, GitLab, Gitea, Forgejo, or Jenkins |
| Post-push CI | Provider run triggered by the pushed commit |

## QUICK REFERENCE

Validate workflow syntax and run provider workflows; inspect the actual post-push job results.

---
For complete details, see AI.md PART 28.
