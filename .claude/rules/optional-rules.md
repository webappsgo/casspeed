# Optional Feature Rules (PART 34-36)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not implement organizations or custom domains unless enabled by an explicit SPEC.md declaration.
- Do not add partial optional features or leave unused optional code in the project.
- Do not relax a non-negotiable requirement when an optional feature is activated.

## CRITICAL - ALWAYS DO
- Treat PARTS 34, 35, and 36 as optional only until the project explicitly activates them; when activated, implement each completely.
- When regular-user multi-user behavior is active, enforce owner-scoped data, auth, sessions, roles, rights, notifications, and account lifecycle.
- When organizations or custom domains are active, meet every tenancy, billing/security boundary, verification, and deletion rule in AI.md.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Are optional PARTS active by default? | No; activation must be explicit in SPEC.md | PART 0 |
| Are they optional after activation? | No; all requirements become mandatory | PARTS 34-36 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Activated optional PART | Feature explicitly enabled in SPEC.md |
| Regular user | Authenticated non-admin account |

## QUICK REFERENCE

Check SPEC.md activation first; if active, read and implement the entire relevant PART and its dependencies.

---
For complete details, see AI.md PART 34-36.
