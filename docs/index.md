# CasSpeed

CasSpeed is a self-hosted internet speed testing service for measuring download and upload throughput, latency, jitter, and packet loss. Its product contract is documented in the repository's [`IDEA.md`](https://github.com/webappsgo/casspeed/blob/main/IDEA.md); implementation requirements are in [`AI.md`](https://github.com/webappsgo/casspeed/blob/main/AI.md).

## Guides

- [Installation](installation.md): Docker, binary, and service deployment
- [PWA behavior](pwa.md): installation, cache updates, and public offline pages
- [Configuration](configuration.md): paths, listener, and server settings
- [API](api.md): versioned HTTP API and result privacy
- [CLI](cli.md): interactive terminal client
- [Agent](agent.md): install and manage machine-level speed-test reporting
- [Admin](admin.md): server administration and setup
- [Security](security.md): authentication, private results, and reporting
- [Integrations](integrations.md): discovery endpoints and external services
- [Development](development.md): build, test, and contribution workflow
- [Translating](translating.md): localization contribution guidance

## Browser pages

Public information pages are `/server/about`, `/server/privacy`, `/server/help`, `/server/help/mcp`, `/server/terms`, `/server/dpo`, `/server/security`, `/server/security/policy`, `/server/security/thanks`, `/server/contact`, and `/server/preferences`; preferences include consent, synchronization, and `/server/preferences/tokens` for owner-scoped API tokens, while `/users/consents` manages account consent. Authentication pages cover login, passkey login, registration when open, user and administrator invitations, external sign-in, email verification, password reset, and username reminders. Health pages are documented with the API because `/server/healthz` returns HTML, JSON, or text according to the request. Signed-in user pages include `/users` and public profiles at `/users/{username}`, `/history`, `/devices`, `/users/agents`, `/users/agents/{name}`, `/users/settings` (account profile), `/users/settings/privacy`, `/users/settings/notifications`, `/users/settings/appearance` (including date/time formats), `/users/notifications`, `/users/data/export`, `/users/data/requests/{request_id}`, `/users/tokens`, and `/users/security` (password, two-factor authentication, and sessions), with passkey management at `/users/security/passkeys` and recovery keys at `/users/security/recovery`. The data export page submits a no-JavaScript request and links to its owner-scoped status page; deletion status after account removal uses a one-time capability form. The isolated admin panel lives below `/server/{admin_path}/` and provides configuration, security, account, network, content, and operations pages; see the admin guide for its route inventory and workflows. Interactive API tools are available at `/server/docs/swagger` (REST) and `/server/docs/graphql` (read-only GraphQL). Their machine-readable contracts are `/api/v1/server/swagger` and `/api/v1/server/graphql`.

## Privacy model

An unshared result is visible only to the originating anonymous session or owning account. A result is public only after its owner explicitly creates a share link. Anonymous results expire according to the configured retention period; authenticated history remains available to its owner. Account owners can manage their profile, devices, tokens, sessions, and two-factor authentication from the browser pages.
