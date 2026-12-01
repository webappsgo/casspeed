# Backend Rules (PART 9, 10, 11, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not use SELECT *, destructive schema changes, raw credential storage, or unparameterized SQL.
- Do not use GeoIP as authentication or as the sole access-control signal; lookup failures fail open for GeoIP.
- Do not trust forwarded client addresses unless the proxy is configured as trusted.

## CRITICAL - ALWAYS DO
- Use SQLite for single-node operation and documented remote database backends for cluster mode; make additive schema initialization idempotent.
- Protect sessions, tokens, logs, and stored secrets using the exact hashing, encryption, retention, masking, and audit requirements.
- Preserve Tor/I2P privacy boundaries and run optional overlay services only under their documented runtime defaults.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What is the default database? | SQLite | PART 10 |
| Can GeoIP grant access? | No; it can only deny and remains one signal | PART 20 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Single-node | One server using local SQLite |
| Cluster node | Server participating in shared remote storage |

## QUICK REFERENCE

Use transactions and owner-scoped access; validate failure paths and keep audit records free of secrets.

---
For complete details, see AI.md PART 9, 10, 11, 32.
