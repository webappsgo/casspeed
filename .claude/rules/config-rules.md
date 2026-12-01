# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not rename configuration keys, add aliases for removed keys, or store credentials in server.yml.
- Do not let malformed configuration, secrets, or optional providers silently weaken security controls.
- Do not perform file writes or extend sessions on GET requests.

## CRITICAL - ALWAYS DO
- Use the exact server.*, data.*, cli.*, and output.* keys and documented defaults from AI.md.
- Keep secrets in secrets.yml with restrictive permissions; merge area files in documented priority order and preserve last-known-good settings on reload failures.
- Validate configuration before applying it and report restart-required settings explicitly.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Where are server settings? | server.yml and ordered yaml.d files | PARTS 5, 12 |
| Where are credentials? | secrets.yml | PART 5 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Area file | One documented configuration ownership area |
| Secrets file | Private runtime credential storage |

## QUICK REFERENCE

Use the admin UI and APIs for settings; verify defaults, invalid values, reloads, and secret separation.

---
For complete details, see AI.md PART 5, 6, 12.
