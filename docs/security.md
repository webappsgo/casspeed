# Security

## Private results and accounts

Unshared speed-test results are private to the account that owns them or the anonymous browser session that created them. Results become public only when an owner explicitly creates a share link. Shared result pages and image exports omit the plain client IP and user agent. User profiles, devices, tokens, and history are owner-scoped.

Use HTTPS for deployments exposed to untrusted networks. Forwarded headers are trusted only from configured proxy peers. Speed-test result records store a one-way client IP hash, not the plain address. For access control and incident investigation, the server records the resolved client IP in operational access logs, security and audit events, rate-limit state, and abuse-blocking records; access to those records is controlled through log retention and permissions. API tokens are bearer credentials: user tokens are shown once, stored as SHA-256 hashes, and can be scoped and expired. The stable operator token is stored in `secrets.yml`, printed only when first generated, and compared without storing it in the database. It can also establish a primary-admin browser session through `/server/auth/login`; that session stores only its authentication method and never exposes the token to JavaScript-readable browser storage. Rotate it at `/server/{admin_path}/security` after fresh authentication using the current session method. The replacement is shown once, invalidates operator-token sessions, and leaves password-authenticated sessions active.

Activation links never trust the incoming request `Host`. They use the validated `server.public_origin`, or the first valid `DOMAIN` hostname with the no-request scheme resolved from the server's HTTPS listener, the latest trusted-proxy scheme, then HTTP. Configure the fixed origin on the URL Detection admin page when TLS terminates at a reverse proxy; clearnet origins require HTTPS. Hostnames learned for own-origin checks and CORS are accepted only from trusted proxy peers.

## Account security

User and administrator accounts are separate. User passwords are never returned by the API. Login may require email verification and, when configured, a second factor. Users can configure authenticator-based two-factor authentication and manage passkeys at `/users/security/passkeys`; the CSRF-protected revoke form posts to `/users/security/passkeys/{passkey_id}/revoke`. Each account has one shared recovery-key set for TOTP and passkeys, including accounts protected only by passkeys. The database stores one-way hashes in `recovery_keys`; it never stores the displayed keys. A pending credential and its pending key set activate together only after the owner acknowledges the one-use ID. The database consumes that acknowledgment, activates the credential and key set, and replaces the previous set in one transaction. Recovery keys are managed at `/users/security/recovery`, and regeneration posts the current password and authenticator code to `/users/security/recovery/regenerate`. New recovery keys are displayed only once and are single-use. Passkey registration requires a secure origin and a password recheck, and a new passkey remains inactive until recovery-key setup is confirmed.

If an administrator completes a required password change but session rotation fails, the existing session remains restricted. The page directs the administrator to log out and sign in again with the new password.

Browser forms for password recovery, username reminders, password reset, email verification, passkey sign-in, and second-factor recovery use a short-lived, host-only CSRF cookie and a matching form token, with same-origin validation on submission. Passkey JSON requests carry the same token and require the browser origin. The JSON API recovery endpoints retain their API request format and do not use browser form tokens.

User tokens use the `usr_` prefix and administrator tokens use `adm_`. Token values are shown once; API listings contain metadata only. Administrators cannot view full user email addresses, passwords, recovery codes, or two-factor secrets. Account suspension revokes active user sessions. Private registration mode disables public registration while preserving admin-issued account setup links.

## External identity

OIDC, LDAP, and SAML sign-in are optional and are available only when both the identity-provider family and an individual provider are enabled and configured. They can authenticate regular users and server administrators through the shared `/server/auth/*` sign-in surface. A new external identity completes provider authentication first, then confirms a normalized username in the browser at `/server/auth/external/username`; this step is required for every new account and has no API mirror. The persistent provider identity, rather than a mutable username or email address, links later sign-ins.

Regular-user provisioning follows each provider's `auto_register` setting and role mapping. Administrator access requires a match in the provider's separate `admin_groups` mapping or a locally provisioned administrator; a regular-user role mapping alone never grants administration access. Membership and roles are reevaluated at each sign-in. See [Integrations](integrations.md#external-identity) for claim, attribute, and group mappings and [Admin](admin.md#external-identity-providers) for provider management.

## Secrets and logs

Keep the configuration, data, and log directories private. `secrets.yml` is created with mode `0600`; it stores the operator token, security-report encryption key, and other generated secrets. Never include tokens, passwords, private keys, or report contents in logs or support requests. Operational security events may include the resolved client IP where AI.md requires it, but do not include credentials, request bodies, or submitted report contents.

## Vulnerability databases

The daily `cve_update` task downloads NVD JSON 2.0 data feeds to `{data_dir}/security/cve/nvd.json`; it never calls the rate-limited NVD API and needs no API key. A first load resumes from individually verified year feeds and the `modified` feed. Daily runs apply changed `modified` records, and refresh changed year feeds after a gap longer than seven days. Each gzip feed is verified against the SHA-256 in its `.meta` file before it is stored. The task has a one-hour deadline and retries transient NVD failures up to three times after the initial attempt. A failed update leaves the last valid database in place.

The optional Trivy OCI database is disabled by default. When enabled with `data.trivy.enabled`, the same task pulls the configured registry image and atomically replaces `{data_dir}/security/cve/trivy/`. It skips a pull while the stored metadata `NextUpdate` is still in the future. NVD and enabled Trivy freshness appear as `cve_nvd` and `trivy_db` in health checks; missing data or a gone/misconfigured source reports `error`, a transient failure or stale data reports `degraded`, and neither check prevents startup.

## GeoIP

GeoIP processing is always active and fails open if a lookup database is missing or a lookup errors. `unknown_behavior` applies only when a working Country database has no record for an address; an unavailable database or failed lookup never triggers a country block and logs `geoip_unavailable` at most once per minute. The weekly `geoip_update` task downloads ASN, Country, City IPv4, and City IPv6 MMDB files independently from the HTTPS GitHub release assets published by `sapics/ip-location-db`; each database has its own freshness marker and `geoip_*` health check. Country rules are operator supplied under `server.geoip`: `deny_countries` blocks listed countries, while a non-empty `allow_countries` allows only listed countries and takes precedence. Unknown-location and Tor behavior default to `allow`. Allowlisted IPs bypass country rules, and private/internal addresses are never looked up. City data is licensed CC BY 4.0; the required DB-IP attribution appears on the About page and in [the project LICENSE.md](https://github.com/webappsgo/casspeed/blob/main/LICENSE.md).

The operator-only `GET /api/{api_version}/server/{admin_path}/network/geoip` response exposes the policy fields and per-file `file`, `database_type`, `build_epoch`, and `size` metadata. It does not return database contents or a legacy `action` field. Metadata is cached at startup and refreshed after scheduled database updates.

## Coordinated disclosure

Use `/.well-known/security.txt` for the configured reporting channels and `/server/security` for the human-readable instructions. The security page links to the disclosure policy at `/server/security/policy`, the acknowledgments page at `/server/security/thanks`, and the report form at `/server/contact?security_id={id}`; the identifier comes from the current security contact information. Reports submitted through this security-specific form are encrypted at rest. Keep the private status token from the confirmation page; `/server/security/report/{tracking_id}` requires that token and exposes only the tracking identifier, status, researcher comment, and disclosure date. While a security keypair exists, the public key is served at `/.well-known/pgp-key.asc`. Administrators review reports at `/server/{admin_path}/security/reports`, edit or reset the Markdown policy at `/server/{admin_path}/security/policy`, manage acknowledgments at `/server/{admin_path}/security/thanks`, and manage the signing key at `/server/{admin_path}/security/keypair`. The operator policy API supports authenticated `GET`, `PUT`, and `DELETE` at `/api/{api_version}/server/{admin_path}/security/policy`.

The administrator keypair page publishes the public key to the configured `web.security.keyservers` when a key is generated or rotated. Use **Republish public key** to retry configured keyservers manually. Delivery state is stored in `{config_dir}/keyservers.state`; transient network errors, HTTP 5xx responses, and HTTP 429 responses use durable exponential retries, while other client errors are final. The `keyserver_retry` task checks for due submissions every 15 minutes. A keyserver already recorded as published for the active fingerprint is skipped.

When no custom policy is saved, the localized built-in policy includes the resolved public server address, other configured `DOMAIN` names, and Tor or I2P addresses only when their exposure settings publish them. The admin policy editor stores custom Markdown in `server.pages.security_policy` in the configuration file that currently supplies it.

Please include the affected component, endpoint, severity, impact, and steps to reproduce. Do not access, modify, or retain other users' data. The service sends an acknowledgment only when configured and does not include report text in that message.

## Public security endpoints

- `/.well-known/security.txt` publishes the service's configured security contact and policy.
- `/.well-known/pgp-key.asc` is available while the security keypair exists.
- `/.well-known/change-password` redirects signed-in users to password management and guests to password recovery.
- `/server/healthz` and `/api/v1/server/healthz` report component health without returning secrets or filesystem paths; JSON, text, and HTML representations are available according to the request path and content negotiation.
- `/server/security`, `/server/security/policy`, and `/server/security/thanks` provide the public security pages.
- `/server/security/report/{tracking_id}` requires the report's private status token.

Unknown `/.well-known/` entries return 404. Debug endpoints are available only when debug diagnostics are enabled by `--debug`, a non-empty `DEBUG` override, or the default for `debug` application mode. Every debug endpoint still requires the operator token; enabling diagnostics never bypasses authentication.
