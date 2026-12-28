# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never rename or remove configuration keys or retain removed keys as aliases unless AI.md specifies the migration.
- Never store credentials in ordinary config files; secrets belong in the defined secret store with restrictive permissions.
- Never let malformed config, environment values, optional datasets, or provider failures abort startup or silently weaken security.
- Never perform state-changing work or extend sessions on GET.
- Never enable debug mode implicitly or bypass authentication/security in any mode.

## CRITICAL - ALWAYS DO
- Normalize and validate paths and config values at input boundaries; apply documented precedence, defaults, and invalid-value behavior.
- Merge server.yml, ordered yaml.d areas, and secrets.yml according to the single-instance/cluster rules; preserve last-known-good state on reload failures.
- Validate a complete candidate config before applying it; report settings that require restart and keep hot-reload behavior explicit.
- Preserve the original TCP peer for trusted-proxy decisions; use the resolved client IP only for the consumers specified by AI.md.

## KEY RULES
- Configuration source of truth and area-file ownership differ between single-instance and cluster operation.
- A reload applies only a fully validated candidate; rejected reloads preserve last-known-good runtime state and report restart-required settings.
- YAML comments go above settings; do not put inline comments after values.
- Debug changes diagnostics only. Credentials remain redacted and security checks remain active.

## QUICK REFERENCE
This is a summary only; re-read the live named AI.md PARTs before making a change.
Check defaults, precedence, invalid values, path safety, secrets, reload recovery, and proxy trust.

---
For complete details, see AI.md PART 5, 6, 12.
