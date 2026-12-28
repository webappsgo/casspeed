# Feature Rules (PART 18-23)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never hardcode or auto-apply regulatory GeoIP country lists; never treat GeoIP as an allow signal.
- Never expose metrics without the documented authentication/default posture or publish tokens in dashboards/config output.
- Never let a failed optional email, notification, scheduler, external dataset, or update source stop normal server startup.
- Never create unverified backup/restore flows, unsafe cleanup, or update installation without integrity and rollback safeguards.
- Never leave feature controls disconnected from runtime behavior or expose private compliance identities in reports/notifications.

## CRITICAL - ALWAYS DO
- Route scheduled work through the built-in scheduler with persistence, cancellation, deadlines, health, and failure handling.
- Apply notification preferences, verified recipient rules, templates, delivery status, retention, and privacy constraints.
- Treat downloaded GeoIP/CVE/blocklist datasets independently; validate and atomically replace them while preserving last-good data.
- Verify and stage updates before install; preserve rollback and readiness behavior.
- Validate backup manifests and limits, protect credentials, and keep restore operations recoverable.

## KEY RULES
- GeoIP failures fail open for GeoIP only; every other security layer remains active.
- Metrics services, backup sets, compliance workflows, and update channels each have explicit API/admin contracts.
- SSL expiry reminders use the fixed 30/14/7/3/1-day ladder; only urgent 7/3/1-day rungs may be emailed, and the configurable threshold accepts only 7, 3, or 1.

## QUICK REFERENCE
This is a summary only; re-read the live named AI.md PARTs before making a change.
Verify schedule, permission, health, retry, freshness, retention, notification, and recovery paths.

---
For complete details, see AI.md PART 18-23.
