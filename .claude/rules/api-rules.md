# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Do not preserve removed project endpoints with redirects or compatibility shims.
- Do not put credentials in URLs or return internal errors, stack traces, or secrets.
- Do not implement TLS/ACME behavior that stores provider credentials in plaintext.

## CRITICAL - ALWAYS DO
- Use the configured versioned API paths, JSON success envelope, RFC 7807 error shape, request IDs, and middleware order from AI.md.
- Derive route documentation and response negotiation from the shared route contract.
- Keep certificate issuance, renewal, challenges, and TLS listener behavior bounded, persisted, and testable.

## KEY DECISIONS (pre-answered)

| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Where is the server API? | /api/{api_version}/server/... | PART 14 |
| How are errors represented? | RFC 7807 problem details | PARTS 9, 14 |

## TERMINOLOGY

| Term | Meaning |
|------|---------|
| Primary value | Route contract's canonical user-facing result |
| API version | Configured version segment in API paths |

## QUICK REFERENCE

Verify method, status, headers, body schema, auth, CSRF, and generated OpenAPI for every route.

---
For complete details, see AI.md PART 13, 14, 15.
