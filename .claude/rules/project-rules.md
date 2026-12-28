# Project Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never change the required MIT license or omit third-party license and dataset attribution.
- Never hardcode project name or organization; resolve values from IDEA.md, then the Git remote, then the project path.
- Never put local build outputs, release binaries, runtime data, config, logs, test data, or caches in the checkout. CI may stage final artifacts in its ephemeral workspace only when its uploader requires workspace-relative paths, as specified in AI.md.
- Never use unvalidated user-controlled paths or trust the working directory as the project root.

## CRITICAL - ALWAYS DO
- Keep project paths relative to the repository root; command scripts must use absolute paths or change to the root explicitly.
- Keep source in the required src/ structure and runtime files in their OS-specific config/data/cache/log paths.
- Use stable internal identifiers for on-disk paths and service identities; ordinary repository renames do not change them.
- Preserve attribution for every dependency, dataset, and embedded asset, including required visible attribution.

## KEY RULES
- AI.md defines implementation rules; IDEA.md defines the product and project variables.
- Root files and directories follow the AI.md allowlist. Local binaries/, releases/, and other generated outputs belong outside the checkout; only AI.md's ephemeral CI upload exception permits workspace staging.
- Keep .gitignore, .dockerignore, README, and LICENSE aligned with their current PART requirements.

## QUICK REFERENCE
This is a summary only; re-read the live named AI.md PARTs before making a change.
Resolve variables first, validate paths at boundaries, and keep generated/runtime files out of source.

---
For complete details, see AI.md PART 2, 3, 4.
