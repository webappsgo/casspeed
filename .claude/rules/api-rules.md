# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Never add undocumented routes, compatibility redirects, or a second source of truth for endpoint contracts.
- Never put credentials in URLs or expose stack traces, secrets, host paths, or private diagnostics in responses.
- Never skip authentication, authorization, request validation, rate limits, request IDs, or required middleware ordering.
- Never store certificate/provider credentials in plaintext or weaken TLS verification.

## CRITICAL - ALWAYS DO
- Define project endpoints in IDEA.md and implement AI.md template routes; keep router, generated OpenAPI, GraphQL/MCP visibility, and route registry aligned.
- Treat IDEA source rows, mounted router rows, and served OpenAPI rows as separate contract layers with their stated conditions and visibility.
- Return required JSON success/error envelopes, status codes, headers, text/binary forms, and negotiated representations.
- Use the operation contract for route auth, visibility, schemas, primary values, messages, and binary/debug metadata.
- Persist certificate/account state securely; implement bounded challenges, renewal, listener behavior, and failure recovery.

## KEY RULES
- API version and path forms come from the configured contract; do not guess route shapes.
- Treat mounted JSON/API, server-rendered HTML page, HTML action, and WebSocket routes as separate inventories with their specified auth and content types.
- Health output, API error bodies, and response negotiation have dedicated PART requirements.

## QUICK REFERENCE
This is a summary only; re-read the live named AI.md PARTs before making a change.
Verify method, auth, ownership, CSRF, status, headers, body schema, and every generated/API documentation view.

---
For complete details, see AI.md PART 13, 14, 15.
