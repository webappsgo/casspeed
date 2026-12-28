# Binary Rules (PART 7, 8, 33)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never enable CGO or build Go code, run tests, or execute project binaries on the host.
- Never embed downloaded security data or invent a server URL, token source, CLI behavior, or unsupported command.
- Never expose credentials in output, logs, command arguments, URLs, or insecure config files.
- Never silently continue using a revoked or expired CLI token.

## CRITICAL - ALWAYS DO
- Build static binaries with CGO_ENABLED=0; use the prescribed Go container and canonical project temp caches/output paths.
- Implement every documented server/client/agent flag, command, output stream, exit code, and platform behavior.
- Honor NO_COLOR, terminal capability detection, language selection, config precedence, and CLI file-permission rules.
- In activated multi-user projects, support scoped tokens, user context, server-side target detection, and documented cluster failover/update behavior.

## KEY RULES
- Server, CLI, and agent binaries have distinct names and release/platform matrices defined in AI.md.
- The server CLI, client CLI, and any agent have separate command and flag contracts; flags from one binary must not leak into another.
- Token revocation/expiry errors must clear cached credentials and prompt for fresh authentication.

## QUICK REFERENCE
This is a summary only; re-read the live named AI.md PARTs before making a change.
Use the toolchain container, validate the exact CLI contract, and keep credentials private.

---
For complete details, see AI.md PART 7, 8, 33.
