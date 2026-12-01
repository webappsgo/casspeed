# Feature Rules (PART 18-23)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not create external cron dependencies, hardcoded regulatory GeoIP lists, unauthenticated metrics defaults, or credential leaks.
- Do not stop server startup because an optional downloaded dataset or service is unavailable.
- Do not leave feature flags or configuration controls disconnected from runtime behavior.

## CRITICAL - ALWAYS DO
- Run scheduled maintenance, data refresh, notification, backup, and renewal work through the built-in scheduler and its health contract.
- Treat GeoIP as deny-only risk input, metrics as authenticated internal endpoints, and backups as validated recoverable artifacts.
- Implement all enabled email, notification, update, and observability flows with admin controls and operator documentation.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| How are scheduled jobs run? | Built-in scheduler | PART 19 |
| What happens when GeoIP fails? | Fail open for GeoIP, keep other security checks active | PART 20 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Metrics service | Prometheus, Grafana, or Loki endpoint with its own token |
| GeoIP preset | Operator-authored list that is never auto-applied |

## QUICK REFERENCE

Verify scheduler failures, metrics authentication, data freshness, and admin controls end-to-end.

---
For complete details, see AI.md PART 18-23.
