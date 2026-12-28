# CI/CD Rules (PART 28)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never call Make in CI, expose write credentials to untrusted fork code, or run unsafe pull_request_target builds.
- Never use unpinned third-party actions/images, inline dependency installation, or non-least-privilege workflow permissions.
- Never let one release tag cancel a different tag's run or omit the exact branch/tag concurrency contract.
- Never finish after a push without checking and resolving the real provider run.

## CRITICAL - ALWAYS DO
- Ship and maintain GitHub Actions, GitLab CI, Gitea Actions, Forgejo Actions, and Jenkins definitions.
- Run explicit build, test, lint, security, secret-scan, workflow-policy, and artifact checks against what exists in the repository.
- Use Renovate as the dependency updater; apply provider-specific variables, registry, permissions, and release ownership rules.
- Use canonical project-scoped caches and output paths in each workflow; keep release artifacts and attestations complete.
- Check triggered provider CI after every push and fix failures before reporting completion.

## KEY RULES
- Branch pushes cancel older runs for the same ref; tag workflows cancel only the same exact tag ref.
- Container CI jobs use the prescribed numeric root user option where specified.
- Build/test output stays under the canonical project temp root; only final upload artifacts may be staged in an ephemeral job workspace when that provider's uploader requires workspace-relative paths.

## QUICK REFERENCE
This is a summary only; re-read the live named AI.md PART before making a change.
Compare all five providers, inspect workflow security and commands, then verify the actual pushed run.

---
For complete details, see AI.md PART 28.
