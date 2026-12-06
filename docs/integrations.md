# Integrations

## Public API and discovery

- REST API: `/api/v1`
- OpenAPI JSON: `/api/v1/server/swagger` and `/api/swagger`
- Swagger UI: `/server/docs/swagger`
- GraphQL UI: `/server/docs/graphql`
- GraphQL request endpoint: `/api/v1/server/graphql`
- Health API: `/api/v1/server/healthz` and `/api/healthz`
- Security contact metadata: `/.well-known/security.txt`
- AI agent discovery: `/.well-known/llms.txt` and `/llms.txt`
- MCP Streamable HTTP: `/api/v1/server/mcp` (aliases: `/api/mcp`, `/mcp`)

The speed test runs against the CasSpeed server itself; no external test network or identity provider is required. Optional OIDC, LDAP, and SAML identity providers are supported and remain unavailable to sign-in until both the provider family and a provider are enabled and configured. Outbound notification webhooks support Telegram, Discord, Slack, Mattermost, Pushover, Gotify, and generic HTTPS JSON; see [admin notifications](admin.md#outbound-notification-webhooks) for role routing, signing, retries, and privacy limits. CasSpeed does not provide federation, Android App Links, or Apple Universal Links.

### External identity

All provider families are disabled by default. Configure provider endpoints and credentials, test the connection, and enable both the family and the provider before offering its sign-in route. Provider secrets are encrypted in `secrets.yml`. `auto_register` defaults to `false`, so create or link local accounts before sign-in unless account creation is deliberately enabled. New regular-user and administrator accounts always pass through first-login username confirmation in the browser.

**OIDC:** Use an issuer with discovery and the Authorization Code flow. The default scopes are `openid`, `profile`, `email`, and `groups`; PKCE with S256, per-request state, and nonce are required. `claims_mapping` maps the username, email, display name, and group claim. If the provider emits role values instead of groups, map `groups` to that claim. `admin_groups` grants administrator access; the independent `role_mapping` maps groups to regular-user roles.

**LDAP:** Configure the LDAP server, service-account bind DN and password, base DN, and user filter. Map `username`, `email`, `name`, `groups`, and immutable `unique_id` with `attributes`. Group values come from the mapped groups attribute; `admin_groups` and `role_mapping` use exact group DNs. Use LDAPS or StartTLS with certificate verification. Plaintext LDAP without TLS is blocked except for localhost testing.

**SAML 2.0:** Configure IdP metadata by URL or XML and map assertion fields with `attribute_mapping`, including a stable `external_id`; a mutable email or display name is not a valid stable identity. The mapped groups assertion drives `admin_groups` and `role_mapping`; group object IDs must be entered as IDs. The SP metadata is available under `/server/auth/saml/{provider}/metadata`, with ACS and SLO endpoints under the same provider path. The administrator can upload or regenerate SP certificates. Automatically generated certificates enter a seven-day overlap when near expiry. During the overlap, SP metadata advertises both the current and staged certificates while the SP keeps signing with the current private key; after seven days, the staged key and certificate are promoted. Startup and the daily rotation job recover interrupted stages. Give pinned-metadata IdPs the updated metadata during the overlap.

External identities support regular-user and administrator sign-in. Administrator group membership is checked separately from regular-user role mapping. See [Security](security.md#external-identity) for account matching and first-login behavior.

### MCP clients

MCP clients connect to any MCP endpoint above using the same API bearer token as REST. Requests use JSON-RPC 2.0 over HTTP `POST` and protocol revision `2026-07-28`; include `MCP-Protocol-Version`, `Mcp-Method`, and the matching protocol version in `_meta`. The server currently exposes API operations from the OpenAPI document through `tools/list` and `tools/call`. Browser-origin requests must be same-origin or match an explicitly configured CORS origin; the wildcard CORS default does not authorize MCP cross-origin requests. Do not send browser session cookies or put tokens in URLs.

### GraphQL clients

GraphQL is read-only and public-data-only. Send a query with `GET` query parameters or a JSON `POST` body to `/api/v1/server/graphql`; `/api/graphql` is an alias. Queries can read public health and the public fields of a shared result by share code. Authenticated, owner-scoped, stateful, binary, document, redirect, and compatibility reads are not GraphQL fields; the endpoint does not accept credentials or visitor cookies.

The GraphiQL page at `/server/docs/graphql` loads its pinned GraphiQL 4.1.2 and React/ReactDOM 18.3.1 assets from the server's embedded static files. It makes no request to a third-party asset CDN.

## Deployment integrations

The service can run as a container or a foreground binary managed by a service supervisor. Configure a trusted reverse proxy to provide HTTPS when needed. Do not enable forwarding-header trust for an arbitrary internet-facing proxy.

Tor hidden service support starts an isolated Tor process when a Tor binary is available. The admin page `/server/{admin_path}/network/tor` configures its hidden service and optional outbound network. Its authenticated API supports status/configuration, onion address regeneration, cancellable vanity searches of up to six characters, candidate application, and external v3 key import; configuration changes apply through the manager. Imports accept a Tor secret-key file by itself, optional matching public-key and hostname files, or a ZIP archive; the public key and hostname are derived from the secret when omitted. I2P eepsite support uses a dedicated `i2pd` process when available and otherwise can connect to an operator-provided SAM bridge. I2P activation defaults on in containers and off elsewhere; `server.i2p.enabled`, `I2P_ENABLED`, or `--i2p` controls activation. The operator can inspect and configure I2P at `/server/{admin_path}/network/i2p`; its authenticated API is `/api/{api_version}/server/{admin_path}/network/i2p` (`GET` and `PATCH`), with `/validate`, `/restart`, and `/regenerate` actions. Overlay addresses appear in `/api/autodiscover` only when the matching `expose` setting is enabled and the service is healthy. A request over Tor receives only its onion origin in the autodiscovery `urls` list; clearnet requests receive the configured public origins. See [configuration](configuration.md) for both overlay settings.
