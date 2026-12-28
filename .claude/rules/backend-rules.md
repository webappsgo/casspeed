# Backend Rules (PART 9, 10, 11, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never use SELECT *, string-built SQL, destructive schema migrations, or store raw passwords/tokens.
- Never treat an optional upstream/download failure as fatal startup failure; never return secrets, stack traces, or private diagnostics publicly.
- Never trust forwarded IP headers from an untrusted peer or use GeoIP as the sole access-control decision.
- Never shell out with user-controlled content, paths, or arguments; never serve active user content as executable browser content.
- Never use the system Tor process or run Tor/I2P with broader privileges than the server process.

## CRITICAL - ALWAYS DO
- Use idempotent additive schema changes, bounded connection pools, parameterized queries, transactions, and query deadlines.
- Enforce owner-scoped access and layered auth, authorization, CSRF, rate limits, validation, and output sanitization.
- Hash tokens and protect secrets with the specified cryptography, rotation, expiry, masking, and audit rules.
- Keep public logs safe while meeting the operational client-IP logging contract; protect audit-chain integrity and retention.
- Preserve the resolved full client IP only for the operational log/audit consumers AI.md names; speed-test result data stores only the required one-way IP hash.
- Run GeoIP as deny-only risk input with fail-open lookup behavior; keep all other security checks active.
- Preserve overlay privacy and persistent identity rules; start only dedicated, app-owned Tor/I2P processes as specified.

## KEY RULES
- SQLite is the single-instance default. Cluster mode requires the specified shared remote database/config/secrets behavior.
- Server-owned and user-owned data use their prescribed stores and schema ownership.
- A failed optional dataset degrades only its own health check.

## QUICK REFERENCE
This is a summary only; re-read the live named AI.md PARTs before making a change.
Trace untrusted input through validation, authorization, storage/network use, logging, and response encoding.

---
For complete details, see AI.md PART 9, 10, 11, 32.
