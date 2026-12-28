# Optional Feature Rules (PART 34-36)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never implement an optional PART unless the project activates it in SPEC.md; never treat activation as permission for partial compliance.
- Never implement PART 35 organizations or PART 36 custom domains for this project: SPEC.md activates PART 34 only.
- Never expose another user's account data, devices, tokens, history, sessions, consents, or private profile fields.
- Never store raw tokens/passwords, reveal credential existence through errors, or allow an external avatar URL to be fetched.

## CRITICAL - ALWAYS DO
- For activated PART 34, implement registration, account lifecycle, MFA/passkeys/recovery, owner-scoped data, privacy, tokens, notifications, and required user/admin pages and APIs completely.
- Apply the canonical reserved-name and username rules consistently at every account/resource entry point.
- Keep profile visibility and sharing preferences authoritative for public profiles and shared test data.
- If a future SPEC activates organizations or custom domains, implement every tenancy, role, verification, routing, SSL, security, and deletion requirement in full.
- Expose organization activity visibility only when PART 35 is active and IDEA.md defines organization activity.

## KEY RULES
- PART 34 is active for CasSpeed because IDEA.md defines registered users and SPEC.md enables it. PARTS 35 and 36 are disabled.
- Activation is an explicit SPEC.md declaration; product features in IDEA.md alone do not activate optional PARTs.
- Built-in roles, invitations, account recovery, external identity, and data-rights flows have exact lifecycle/security contracts.

## QUICK REFERENCE
Check SPEC activation first; then enforce owner scope and all activated PART requirements end to end.

---
For complete details, see AI.md PART 34-36.
