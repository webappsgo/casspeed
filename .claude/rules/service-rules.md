# Service Rules (PART 24, 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not run system services as root or silently substitute user-service behavior for system-service intent.
- Do not invoke privilege escalation or service managers without the documented consent and platform checks.
- Do not claim lifecycle support without verifying the target manager's install, status, reload, and removal behavior.

## CRITICAL - ALWAYS DO
- Use least-privilege service identities, owned runtime paths, and privilege-drop verification.
- Support only the service managers and operations specified for each OS; report unsupported operations clearly.
- Separate system service lifecycle from user service fallback and implement the documented elevation flow.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What privileges should the service use? | A dedicated unprivileged identity | PART 24 |
| When may user mode be used? | When explicitly selected or the documented fallback applies | PART 24 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| System service | OS-managed service with dedicated account |
| User service | Per-user service without system installation |

## QUICK REFERENCE

Test manager dispatch, identity, permissions, elevation, and cleanup inside supported OS environments.

---
For complete details, see AI.md PART 24, 25.
