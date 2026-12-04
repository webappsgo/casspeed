# HTTP API

CasSpeed's canonical REST base is `/api/{api_version}`, selected by `server.api_version` (`v1` by default; `v1` and `v2` are supported). Routes below use `v1` as the default example; substitute the configured version when it is `v2`. The running server publishes its OpenAPI contract at `/api/{api_version}/server/swagger`; Swagger UI is available at `/server/docs/swagger`. JSON responses use an `ok` field and structured data or errors. Error bodies must not expose filesystem paths, credentials, or private user data.

## Speed tests and sharing

| Method | Route | Purpose |
|---|---|---|
| `POST` | `/api/{api_version}/speed-tests` | Start an anonymous or authenticated test |
| `GET` | `/api/{api_version}/speed-tests/{id}/status` | Connect to the test's WebSocket progress/result channel |
| `GET` | `/api/{api_version}/speed-tests/{id}/download` | Download bounded measurement data |
| `POST` | `/api/{api_version}/speed-tests/{id}/uploads` | Submit bounded upload measurement data |
| `GET` | `/api/{api_version}/speed-tests/{id}` | Read an owned private result |
| `GET` | `/api/{api_version}/speed-tests` | List the authenticated user's history |
| `POST` | `/api/{api_version}/speed-tests/{id}/shares` | Explicitly create a public share link |
| `GET` | `/api/{api_version}/shares/{code}` | Read a shared result |
| `GET` | `/api/{api_version}/shares/{code}/images/png` | Export a shared result as PNG |
| `GET` | `/api/{api_version}/shares/{code}/images/svg` | Export a shared result as SVG |

An unshared result is visible only to its owning account or the anonymous browser session that started it. A share link makes the result public. Shared responses omit the plain client IP and user agent. Treat the share URL as public.

Starting a test has an empty request body and returns `{ok, data: {test_id, status, duration_seconds, threads, chunk_size}}`; the settings are selected by the server. History accepts `limit` from 1 through 100 (default 50) and a non-negative `offset` (default 0), returning result summaries plus `{limit, offset, has_more}` pagination metadata. Uploads send raw `application/octet-stream` bytes, are limited to 16 MiB, and return the accepted byte count and elapsed milliseconds. Download `bytes` defaults to 1 MiB and accepts 64 KiB through 16 MiB.

The browser client bounds each measurement phase to 100 download requests and 7 upload requests per test. These transfers still use the configured read, write, and global rate limits; a request rejected by those limits fails the measurement. The server-side request limits also apply to direct API clients.

## Initial setup

Before setup is complete, the first-start setup token authorizes setup API requests only through `Authorization: Bearer <setup-token>`. The token is not accepted in a request body, cookie, or query parameter. `GET /api/{api_version}/server/{admin_path}/setup` reports completion status and the durable state of each step. `POST /api/{api_version}/server/{admin_path}/setup/verify` validates the Bearer token; account (username, valid admin email, and password), token, config, security, TOTP, services, and completion steps use the same Bearer credential. Successful steps persist immediately; sensitive draft fields are encrypted in the server database, and setup resumes after a restart or setup-token rotation. The primary admin remains unusable until atomic completion. `POST .../setup/token` discloses the generated admin API token once. Retrying before acknowledging replaces the unacknowledged token and returns the replacement; it never repeats the same plaintext token. TOTP verification returns one-time recovery keys and an acknowledgment ID; enrollment remains pending until the acknowledgment endpoint accepts that ID.

The browser wizard starts with a no-JavaScript form that POSTs `setup_token` to `/server/{admin_path}/setup`. The first wizard page is rendered at that URL without a redirect. Every subsequent browser form includes the setup token and CSRF value and POSTs to its step route (`account`, `token`, `config`, `security`, `services`, or `complete`), including the setup-scoped TOTP forms. Setup completion invalidates the setup token.

## Email template tests

`POST /api/{api_version}/server/{admin_path}/email/templates/{name}/test` sends one real test email. The JSON body requires `to`; optional `subject` and `body` fields provide unsaved editor content, while omitted fields use the saved or default template. The subject is prefixed with `[TEST]`. Success returns `sent_to`, `template`, and `subject`; an invalid address or template value returns `422`, unavailable SMTP returns `503`, and a delivery failure returns `502`. The browser editor defaults its recipient to the administrator email and warns that the message is sent.

## Server notification policy

The operator policy page is `/server/{admin_path}/notifications`. Its no-JavaScript form requires the administrator session, a same-origin POST, and CSRF protection. The Bearer-protected API mirror is `GET` and `PATCH /api/{api_version}/server/{admin_path}/notifications`. The response contains the WebUI notification switches, `ssl_expiring_days`, and the server-wide `email_events` map; it never contains SMTP credentials. PATCH accepts those fields partially, rejects unknown fields and unsupported email event names, and preserves omitted values. Email event defaults are `false` for `startup`, `shutdown`, `backup_complete`, and `update_available`; `true` for `backup_failed`, `ssl_expiring`, `ssl_renewal_failed`, `login_alert`, `security_alert`, `scheduler_error`, `password_changed`, `two_factor_changed`, `token_regenerated`, `recovery_key_used`, `recovery_keys_low`, `update_installed`, `update_failed`, `update_staged`, and `welcome`; and `false` for `ssl_renewed`. The SSL reminder day setting accepts only `7`, `3`, or `1`. A user or administrator's optional email preference applies after the server-wide event policy; required security events remain enabled. Email delivery also requires an available SMTP transport and a verified recipient.

## Accounts

`GET /api/{api_version}/users` returns the authenticated user's JSON-visible profile; secrets, password state, and external identity data are excluded. `PATCH` accepts only the supplied `display_name`, `bio`, `location`, `website`, `timezone`, `language`, `visibility`, and `share_show_username` fields, leaving omitted fields unchanged. Account settings at `/users/settings` return exactly `display_name`, `bio`, `location`, `website`, and `timezone`; privacy settings at `/users/settings/privacy` return `visibility` and `show_email`; appearance settings at `/users/settings/appearance` return `theme`, `font_size`, `date_format`, `time_format`, and `reduce_motion`. Their PATCH routes accept non-empty partial objects containing only those fields. Unknown keys return `400`, invalid values return `422`; website must be an HTTPS URL or empty, and timezone must be an IANA name or `null`. Per-event notification preferences are handled separately at `/users/notifications/preferences`.

`POST /api/{api_version}/users/devices` accepts only `{ "name": "…" }` with a non-empty name of at most 64 characters. Device list, create, and delete responses have typed `data` models and never include credentials.

`GET /api/{api_version}/users/security` returns password configuration, active-session count, a local password-change URL, and safe passkey metadata. `GET /api/{api_version}/users/security/sessions` lists only session ID, creation/expiry times, and whether it is the current browser session; the page and API responses use `Cache-Control: no-store`. Deleting an owned session returns `{ "ok": true, "data": { "status": "revoked" } }`; no session payload or credential is exposed. Revoking the current browser session clears its `user_session` cookie, and the page redirects to the login form; revoking another session returns to the session list.

TOTP and passkey API operations use typed request and response models. The browser security pages use their own CSRF-protected form routes under `/users/security`; they never call the versioned API. Each account has one recovery-key set shared by TOTP and passkeys, including passkey-only accounts. The hashes are stored in `recovery_keys`; `recovery_acknowledgements` binds the one-use acknowledgment hash to one pending credential and key set. Acknowledgment consumes the ID, activates that credential and set, and deletes the previous set atomically. Passkey enrollment's browser ceremony uses same-origin `/users/security/passkeys/registration/start` and `/users/security/passkeys/registration/complete` actions, then submits the one-use `acknowledgement_id` and `acknowledged=true` to `/users/security/recovery-keys/ack`. The versioned API's passkey removal answers `204` for an owned credential and `404` when the credential does not belong to the caller.

The browser registration route is `/server/auth/register`; public registration is available only when `users.enabled` is true and `users.registration.mode` is `open`. Login, logout, registration, and password recovery are also available as API operations:

| Method | Route | Purpose |
|---|---|---|
| `POST` | `/api/{api_version}/server/auth/register` | Register when open registration is enabled |
| `POST` | `/api/{api_version}/server/auth/login` | Authenticate and return a 24-hour named Bearer token; returns a single-use partial token when 2FA is required |
| `POST` | `/api/{api_version}/server/auth/logout` | Revoke the authenticated Bearer token |
| `POST` | `/api/{api_version}/server/auth/refresh` | Rotate a web-session cookie and extend its idle expiry; Bearer tokens receive `400` because their lifetime is fixed |
| `POST` | `/api/{api_version}/server/auth/password/forgot` | Request a password reset without revealing whether an account exists |
| `POST` | `/api/{api_version}/server/auth/password/reset` | Use a valid one-time reset token |
| `POST` | `/api/{api_version}/server/auth/password/change-required` | Change a password in a restricted temporary or expired-password session |
| `POST` | `/api/{api_version}/server/auth/username/forgot` | Request a username reminder without revealing whether an account exists |
| `POST` | `/api/{api_version}/server/auth/verify` | Verify an email address with a one-time token |
| `POST` | `/api/{api_version}/server/auth/2fa` | Complete a pending TOTP login challenge |
| `POST` | `/api/{api_version}/server/auth/recovery/use` | Complete a pending login with a one-time recovery code |
| `POST` | `/api/{api_version}/server/auth/passkey/challenge` | Start passkey sign-in |
| `POST` | `/api/{api_version}/server/auth/passkey/verify` | Verify a passkey sign-in response |
| `GET` / `POST` | `/api/{api_version}/server/auth/invite/user/{token}` | Inspect or accept a user invitation |
| `GET` | `/api/{api_version}/users` | Read the current user's profile |
| `PATCH` | `/api/{api_version}/users` | Update the current user's profile |
| `GET` | `/api/{api_version}/users/settings` | Read the current user's settings |
| `PATCH` | `/api/{api_version}/users/settings` | Partially update account settings |
| `GET` / `PATCH` | `/api/{api_version}/users/settings/privacy` | Read or partially update privacy settings |
| `GET` / `PATCH` | `/api/{api_version}/users/settings/appearance` | Read or partially update appearance settings |
| `GET` / `PATCH` | `/api/{api_version}/users/notifications/preferences` | Read or partially update per-event notification preferences |
| `GET` | `/api/{api_version}/users/security` | Read the current user's security summary |
| `PATCH` | `/api/{api_version}/users/email` | Request an account email change |
| `GET` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile` | Read the authenticated administrator's profile |
| `PATCH` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile` | Update the authenticated administrator's username and email settings |
| `GET` | `/api/{api_version}/users/security/2fa` | Read authenticator-based two-factor status |
| `POST` | `/api/{api_version}/users/security/2fa/start` | Start TOTP enrollment; requires the current password |
| `POST` | `/api/{api_version}/users/security/2fa/verify` | Verify the pending code and return one-time recovery keys plus an acknowledgment ID |
| `POST` | `/api/{api_version}/users/security/recovery-keys/ack` | Activate the pending TOTP enrollment after explicit acknowledgment |
| `POST` | `/api/{api_version}/users/security/2fa/disable` | Disable two-factor authentication after reauthentication |
| `GET` | `/api/{api_version}/users/security/recovery` | Read recovery-code status |
| `POST` | `/api/{api_version}/users/security/recovery/regenerate` | Regenerate recovery codes |
| `GET` | `/api/{api_version}/users/security/passkeys` | List passkeys |
| `POST` | `/api/{api_version}/users/security/passkeys/registration/start` | Start WebAuthn registration with the current password |
| `POST` | `/api/{api_version}/users/security/passkeys/registration/complete` | Complete WebAuthn registration and return recovery keys once |
| `DELETE` | `/api/{api_version}/users/security/passkeys/{passkey_id}` | Revoke an owned passkey |
| `GET` | `/api/{api_version}/users/devices` | List the current user's devices |
| `POST` | `/api/{api_version}/users/devices` | Add a named device |
| `DELETE` | `/api/{api_version}/users/devices/{device_id}` | Remove an owned device |
| `GET` | `/api/{api_version}/users/tokens` | List token metadata (never token values) |
| `POST` | `/api/{api_version}/users/tokens` | Create a user token; its value is returned once |
| `GET` | `/api/{api_version}/users/tokens/{token_id}` | Read owned token metadata without its secret |
| `POST` | `/api/{api_version}/users/tokens/{token_id}/rotate` | Replace an owned token value while preserving its settings; the new value is returned once |
| `DELETE` | `/api/{api_version}/users/tokens/{token_id}` | Revoke an owned token |
| `POST` | `/api/{api_version}/users/data/export` | Request a personal data export |
| `GET` | `/api/{api_version}/users/data/export/{export_id}` | Download a ready export |
| `POST` | `/api/{api_version}/users/data/delete` | Queue account deletion after fresh identity verification |
| `GET` | `/api/{api_version}/users/data/requests/{request_id}` | Read the authenticated user's request status |
| `POST` | `/api/{api_version}/users/data/delete/{request_id}/cancel` | Cancel a queued deletion after fresh identity verification |
| `POST` | `/api/{api_version}/users/reauthenticate` | Verify the password and any required second factor for a session-bound proof |
| `POST` | `/api/{api_version}/users/reauthenticate/passkey/challenge` | Issue a five-minute, single-use passkey assertion challenge |
| `GET` / `PATCH` | `/api/{api_version}/users/consents` | Read consent history or append account consent choices |
| `POST` | `/api/{api_version}/users/consents/import` | Import the current cookie consent snapshot into the authenticated account |
| `GET`, `POST`, `PATCH`, `DELETE` | `/api/{api_version}/users/avatar` | Read, upload, select Gravatar, or reset the current user's avatar |

Signed-in users can also manage their API tokens in the no-JavaScript page at `/users/tokens` (also available from the preferences hub). The API list and detail routes return metadata only; creation accepts `name`, optional `scope` (`read`, `read-write`, or `global`), and optional RFC3339 `expires_at`, and returns `201`. Create and rotate are owner-scoped; missing or foreign token IDs return `404`. Rotation returns exactly `{ "ok": true, "data": { "id": "…", "token": "…" } }` with `200`, preserves name/scope/expiry, and invalidates the previous value immediately. Secret-bearing API responses use `Cache-Control: no-store`; the list, detail, and revoke responses never contain the secret. The token page uses POST→303→GET, account-session authentication, same-origin validation, and CSRF. Its one-use `user_token_view` cookie contains only the token ID; the secret stays in short-lived server memory and is consumed on the next page load. The token is shown in a no-store “Your token” card once, with Copy; existing entries display a masked value using the stored prefix and last four characters. The `tokens.token_last4` metadata is stored and replaced atomically with the hash during rotation; older records whose one-way hash predates the field cannot have their historical suffix recovered.

Call `POST /api/{api_version}/users/reauthenticate` with `{"password":"…","second_factor":{"type":"totp|recovery_key|passkey","proof":"…"}}` before exporting, deleting, or cancelling a deletion. A passkey factor uses an assertion response object with its `challenge_id` and `credential`; obtain the challenge from `/api/{api_version}/users/reauthenticate/passkey/challenge`. When MFA is enrolled, a second factor is required. Successful verification is bound to the exact account session or Bearer token, expires after 15 minutes, and is consumed by one data-rights action. Invalid, missing, expired, or replayed proofs return `401 REAUTHENTICATION_REQUIRED`.

Export requests return `202 Accepted` with a `request_id` and `status_url`; repeated requests reuse the active request. Poll the status endpoint until it is `ready`, then download the format 1 JSON bundle. The worker records its claim time and identity and retries an abandoned processing request after 15 minutes, for at most three claims; an exhausted request fails with the stable `worker_lost` reason. The server stores the encrypted export with mode `0600`, expires it after seven days, and retains terminal request metadata for 30 days. Deletion requests require `{"confirm":true}`, remain queued for 24 hours, and keep the account usable during this cooling-off period. A successful deletion request returns `202 Accepted` with `request_id`, `status`, `status_url`, and `due_at`. Repeated active deletion requests reuse the existing request and do not reveal its one-time status capability again. Consent choices are append-only: `PATCH /api/{api_version}/users/consents` accepts a `consents` map with `preferences` and/or `analytics` boolean values; `essential` is always true. `POST /api/{api_version}/users/consents/import` accepts the percent-encoded cookie snapshot as `cookie_consent`. GET returns the latest values and full history. External avatar URLs are unsupported and are never fetched or proxied. Uploaded avatars are served through an owner-aware application route.

In the browser, `/users/data/export` is the no-JavaScript export and deletion request page. After an export request, it redirects to `/users/data/requests/{request_id}`, which displays the owner-scoped state and offers the download only when ready. A queued deletion can be cancelled from its request page after fresh identity verification. If deletion completes, `/users/data/requests/{request_id}/status` accepts the one-time capability through a CSRF-protected form and shows the terminal result once.

The deletion response also returns `status_capability` exactly once. It is a 256-bit secret carried in the JSON body, not in the status URL; only its SHA-256 hash is stored. Save it securely. After the account is deleted, open the returned `/users/data/requests/{request_id}/status` URL, enter the capability into the CSRF-protected form, and submit it to view the terminal result once. The capability expires 30 days after the request reaches a terminal state and cannot be replayed. It must never be placed in a URL, log, referrer, or reusable browser storage.

An administrator can list their own sessions with `GET /api/{api_version}/server/{admin_path}/{admin_username}/profile/security/sessions` and revoke another own session with `DELETE .../sessions/{id}`. The current session cannot be revoked. The no-JavaScript security page uses the CSRF-protected form `POST /server/{admin_path}/{admin_username}/profile/security/sessions/{id}/revoke`; revocations are audited.

The user email settings page is `/users/settings/email`. Its CSRF-protected form actions change the account email, change or remove the notification email, or use the verified account email for notifications. Account email changes require the current password and do not take effect until verified. Notification email changes likewise require verification before delivery uses the new address.

Administrators manage their own account and notification addresses at `/server/{admin_path}/{admin_username}/profile`. The page uses CSRF-protected POST forms and works without JavaScript. `GET` and `PATCH /api/{api_version}/server/{admin_path}/{admin_username}/profile` expose only the authenticated administrator's profile; changing either address requires the current password. Changing the account address also requires a current TOTP code when 2FA is enabled. When email verification is enabled and SMTP is available, a pending address remains inactive until its one-time verification link is used. Security mail uses the verified account address; general notification mail uses the verified notification address, falling back to the verified account address.

Avatar type is persisted as `gravatar` or `upload`. Gravatar responses include size-specific URLs for `original`, `256`, `128`, `64`, and `32` pixels. Uploads accept PNG, JPG/JPEG, GIF, BMP, WebP, and ICO files up to 2 MB; the application crops and stores PNG variants. SVG uploads are rejected. Public uploaded images use a five-minute cache; private profile images require the owner session and are not cached. Tor requests receive the built-in default avatar.

The account settings page includes a no-JavaScript avatar form at `/users/settings`; its multipart POST uses the existing settings route and is protected by same-origin and CSRF checks. Choose `gravatar` or `upload`. Uploads require a raster image of at least 64×64 pixels. Signed-in page headers show the user's 32×32 avatar; Tor requests use the built-in local default.

Appearance date and time settings use locale-native layouts by default (`date_format: auto`, `time_format: auto`). Users may choose `YYYY-MM-DD`, `MM/DD/YYYY`, or `DD/MM/YYYY` for dates and `12h` or `24h` for times. Rendered timestamps use the selected interface language and the account timezone, falling back to the server timezone when the account timezone is unset; machine-readable API timestamps remain UTC RFC 3339.

API login accepts `identifier` and `password`; a user identifier may be a numeric user ID, username, or email address. API login sets no cookie. A regular-user login returns `data.token` as a one-time-displayed `usr_` Bearer token; an administrator login returns a named `adm_` Bearer token. Both are stored by hash with a 24-hour expiry and can be revoked. When TOTP or a passkey requires another step, login returns `data.requires_2fa` and a five-minute `data.partial_token` instead. A regular-user API login from a previously unseen IP and device combination creates the required security login alert; the server stores only SHA-256 fingerprints for this comparison and expires them after 90 days.

Web sessions can be refreshed through `POST /server/auth/refresh` or `POST /api/{api_version}/server/auth/refresh` using the configured user or administrator session cookie (defaults: `user_session` and `admin_session`). Refresh rotates the session ID, invalidates the old ID immediately, and returns `data.expires_at`; Bearer tokens cannot be refreshed. Cookie names, maximum age, idle timeout, and security attributes are configured under `server.session`.

User self-management routes require an authenticated user identity. API tokens are sent as `Authorization: Bearer <token>`; browser forms use the account session and CSRF protection. Routes identify the current user from the credential and do not accept a caller-selected user ID. There is no API to read another user's profile, devices, tokens, or test history. The live OpenAPI document is the authoritative request/response schema.

Notification preferences are event-keyed under `notifications.webui` and `notifications.email`. The required security events `password_changed`, `two_factor_changed`, `login_alert`, `recovery_key_used`, and `recovery_keys_low` stay enabled in WebUI and email when SMTP is available. Recovery-key emails include the remaining-key count and never include a key. Optional `api_token_created`, `api_token_revoked`, and `profile_updated` events are WebUI-only. WebUI and email choices are independent, unknown event keys are rejected, and required events cannot be disabled. The no-JavaScript settings form at `/users/settings/notifications` lists the applicable event/channel choices and reports SMTP availability. Security email uses the verified account address. General notification email uses the separately verified notification address when set, otherwise the verified account address. Emails render the administrator-managed event template.

The no-JavaScript recovery page at `/users/security/recovery` shows only the number of remaining recovery keys. Regeneration requires the account password and current authenticator code in a same-origin, CSRF-protected form; newly generated keys are displayed once and replace the previous set.

The browser notification center connects to the same-origin WebSocket at `/users/notifications/ws` with the configured user session cookie. It receives an initial `connected` event with `unread_count`, then owner-scoped `notification` events after the record is persisted. Titles and messages are localized to the connected user's language. The browser reconnects with exponential backoff and jitter, shows a localized reconnect status, and refreshes the unread badge and notification list through `GET /api/{api_version}/users/notifications`. Failed HTTP refreshes honor `Retry-After` when present. Live events use the shared accessible toast queue; errors remain until dismissed, while configured success, info, and warning durations are served by `/static/css/runtime.css`.

## Administration

The administrator rate-limit settings are available at `/api/{api_version}/server/{admin_path}/security/ratelimit`. `GET` returns the current always-on limits under `settings`; `PATCH` accepts a partial JSON object with any of `read`, `write`, `health`, `strict`, `auth_failures`, `global_burst`, and `auth`. Each window is expressed in seconds. Values must be positive and within the supported bounds. These routes require an administrator Bearer token; the browser settings page uses a CSRF-protected HTML form at `/server/{admin_path}/security/ratelimit`.

Additional account-security operations include `POST /api/{api_version}/users/security/password` to change a password, `GET /api/{api_version}/users/security/sessions` to list active sessions, `DELETE /api/{api_version}/users/security/sessions/{session_id}` to revoke one, and `POST /api/{api_version}/users/security/recovery-keys/ack` to acknowledge one-time recovery-code display. The browser uses the CSRF-protected form action `POST /users/security/recovery-keys/ack` and returns to `/users/security`. The acknowledgment body contains the one-time `acknowledgement_id` returned by enrollment verification and `acknowledged: true`; without both values, enrollment remains pending. User token metadata can be read at `GET /api/{api_version}/users/tokens/{token_id}`; token creation and rotation return a raw secret once, and rotation immediately invalidates the previous value while preserving the token's name, scope, and expiry.

Public registration is available only with `server.users.enabled: true` and `server.users.registration.mode: open`; private mode returns 404 for public registration. Server administrators can issue a single-use user setup link in either mode. Users choose their own password through that link. Admin moderation routes are under `/api/{api_version}/server/{admin_path}/moderation/users`; user email addresses are masked in moderation responses.

## Preferences, consent, and contact

Guest preferences use a cookie and do not require an account. The browser form at `/server/preferences` uses CSRF protection; JSON preferences are available through these routes:

| Method | Route | Purpose |
|---|---|---|
| `GET` / `POST` | `/api/{api_version}/server/preferences` | Read or update theme, language, and consent preferences |
| `GET` | `/api/{api_version}/server/preferences/sync` | Export preferences for use on another device |
| `GET` | `/api/{api_version}/server/preferences/sync/import` | Import preferences using a sync code |
| `GET` / `POST` | `/api/{api_version}/server/contact` | Read the contact form descriptor or submit a reviewed report |

Contact submission is a two-stage flow: first validate and review the submitted fields, then confirm delivery. CAPTCHA and security-report fields depend on the configured form type. The descriptor does not return secret provider credentials.

Public server pages with JSON representations are available at `/api/{api_version}/server/{page}` for the pages enabled in the running application. The public profile lookup is `GET /api/{api_version}/users/{username}` and returns only fields allowed by that user's visibility settings.

### User invite administration

Administrator bearer tokens manage username-bound, single-use user-registration invites at `/api/{api_version}/server/{admin_path}/users/invites`:

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/{api_version}/server/{admin_path}/users/invites` | List invite metadata |
| `POST` | `/api/{api_version}/server/{admin_path}/users/invites` | Create a fixed-username invite with `{ "username", "role", "expires_at" }`; `role` and `expires_at` are optional and default to the configured user role and invite lifetime |
| `GET` | `/api/{api_version}/server/{admin_path}/users/invites/{id}` | Read invite metadata |
| `DELETE` | `/api/{api_version}/server/{admin_path}/users/invites/{id}` | Revoke an invite |

The raw invite code is returned only at creation; storage retains its SHA-256 hash. User invites always have one use and activate only the fixed username selected by the administrator. Used, revoked, and expired invites remain in history. Revocation updates the retained row and unknown or already inactive IDs return 404. Public acceptance accepts `{ "email", "password" }`; it returns the fixed username and a masked email. Invalid, expired, used, and revoked invite tokens share a generic 404 response. Server Admin invites use `POST /api/{api_version}/server/{admin_path}/admins/invite` to create, `GET /api/{api_version}/server/{admin_path}/admins/invites` to list the caller's own metadata, and `DELETE /api/{api_version}/server/{admin_path}/admins/invites/{id}` to revoke. Lists contain only `id`, `status`, `use_count`, `max_uses`, `expires_at`, and `created_at`; they never include the URL or code hash. Revocation retains the row with `status: revoked` and returns 404 for another administrator's invite. The web twin lists invites at `/server/{admin_path}/admins/invite` and uses the CSRF-protected, fieldless `POST /server/{admin_path}/admins/invites/{id}/revoke` form. Server Admin invite creation accepts optional `{ "expires_at", "max_uses" }`; `max_uses` defaults to 1, accepts 1–100, and allows 0 only for an explicitly requested unlimited invite. The invitee sets username, email, and password; completion never returns a credential or raw token. The create response returns `id`, `url`, `expires_at`, and `max_uses`. The live OpenAPI document specifies request and response fields.

Public server pages have JSON representations under `/api/{api_version}/server/`, including health, help, privacy, DPO, security policy, security acknowledgments, and about information. On Tor requests, privacy responses keep third-party service names and disclosures but omit external policy URLs; consent links stay on the onion service. Contact form submissions use a two-step review and confirmation flow; the API descriptor exposes active form fields, stable option values, localized option labels, and captcha requirements without returning provider secrets.

Administrators configure analytics at `/server/{admin_path}/tracking` and `GET`/`PATCH /api/{api_version}/server/{admin_path}/tracking`. Provider scripts are emitted only after analytics consent. Privacy configuration is available through `GET`/`PATCH /api/{api_version}/server/{admin_path}/pages/privacy`.

## Administration API

Administration APIs are below `/api/{api_version}/server/{admin_path}/` and require an administrator bearer token. The mounted management families are:

| Methods | Route | Purpose |
|---|---|---|
| `GET`, `PUT` | `/api/{api_version}/server/{admin_path}/settings` | Read or update server settings |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/pages` | Read or update public page content |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/pages/{section}` | Read or update one public page section |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/privacy` | Read or update privacy disclosures |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/pages/privacy` | Privacy settings compatibility path |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/tracking` | Read or update analytics settings |
| `POST` | `/api/{api_version}/server/{admin_path}/restart` | Restart the server with `{"confirm":"RESTART"}`; returns `202 {"restarting":true}` when a restart supervisor is active, `422` for missing or incorrect confirmation, or `409 NO_SUPERVISOR` when no supported supervisor can restart the process |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/security/ratelimit` | Read or update always-on request limits |
| `GET`, `POST` | `/api/{api_version}/server/{admin_path}/security/blocked-ips` | List or create IP/CIDR blocks |
| `GET`, `PATCH`, `DELETE` | `/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}` | Read, extend or make permanent, or release an exact IP/CIDR block; released records remain in history |
| `POST` | `/api/{api_version}/server/{admin_path}/security/blocked-ips/bulk` | Unblock up to 500 addresses or CIDRs; unknown entries are returned in `not_found` without failing other entries |
| `GET` | `/api/{api_version}/server/{admin_path}/security/blocked-ips/export` | Download current blocks as CSV (default) or JSON using `?format=csv|json` |
| `DELETE` | `/api/{api_version}/server/{admin_path}/security/blocked-ips/expired` | Purge expired, unreleased, non-permanent blocks |
| `GET`, `POST` | `/api/{api_version}/server/{admin_path}/security/allowlist` | List or add trusted IP/CIDR entries |
| `DELETE` | `/api/{api_version}/server/{admin_path}/security/allowlist/{id}` | Remove an allowlist entry by its normalized CIDR identifier |
| `GET` | `/api/{api_version}/server/{admin_path}/security/allowlist/check/{ip}` | Check whether an address matches the allowlist |
| `GET` | `/api/{api_version}/server/{admin_path}/security/locked-accounts` | List currently locked user and administrator accounts |
| `DELETE` | `/api/{api_version}/server/{admin_path}/security/locked-accounts/{kind}/{id}` | Unlock one user or administrator account |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/security/auth` | Read or update password, two-factor, and external-provider enablement settings |
| `GET` | `/api/{api_version}/server/{admin_path}/compliance` | Read enabled standards, per-standard scores, control statuses, findings, and breach counts |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/compliance/standards` | List or enable/disable a known compliance standard |
| `POST` | `/api/{api_version}/server/{admin_path}/compliance/report` | Queue an immutable compliance report; optional body: `{"standard":"gdpr"}`; returns `202` with `report_id` and `status: queued` |
| `GET` | `/api/{api_version}/server/{admin_path}/compliance/report/{report_id}` | Returns `202` with `status: queued` while generating, then `200` with the immutable snapshot containing standards, scores, control statuses, and findings |
| `GET`, `POST` | `/api/{api_version}/server/{admin_path}/compliance/breaches` | List breaches or report one with `occurred_at`, `discovered_at`, `severity`, `type`, `summary`, `description`, `affected_data`, `affected_count`, `detection_method`, and optional `containment` |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}` | Read a breach or move its status forward; backward transitions return `422 INVALID_TRANSITION` |
| `POST` | `/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}/investigate`, `/contain`, `/notify`, `/resolve` | Apply a breach lifecycle action |
| `GET` | `/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}/affected`, `/timeline` | Read the estimated affected count, affected-data category names, and queued/sent/failed notification counts or the event timeline. User identities are never returned. |
| `GET` | `/api/{api_version}/server/{admin_path}/compliance/breaches/{breach_id}/report?authority={standard}&format=json|md` | Download an authority report draft for an enabled standard; defaults to JSON. Reports are never submitted externally and contain no affected-user identities. |
| `GET` | `/api/{api_version}/server/{admin_path}/compliance/audit` | Read audit events with optional `cursor`, `limit` (1–100), `event_type`, `from`, and `to` filters |
| `GET` | `/api/{api_version}/server/{admin_path}/security/tokens` | List only the authenticated administrator's API token metadata |
| `DELETE` | `/api/{api_version}/server/{admin_path}/security/tokens/{id}` | Revoke one API token owned by the authenticated administrator |
| `POST` | `/api/{api_version}/server/{admin_path}/security/tokens/{id}/rotate` | Rotate one API token owned by the authenticated administrator and return its new secret once |
| `GET` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/token` | Read the authenticated administrator's named profile-token metadata, without the secret; `404` when none exists |
| `POST` | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/token` | Create the profile token (`201`) or regenerate it in place (`200`), returning its secret once; Bearer only, empty body, no-store |

The browser profile page uses session authentication, CSRF, current password, and TOTP when enabled. `POST /server/{admin_path}/{admin_username}/profile/token` creates or regenerates the profile token. `POST /server/{admin_path}/{admin_username}/profile/token/existing` adopts a same-admin active `adm_` token outside agent scope. These web forms never echo a submitted credential, and the adoption action does not disclose a token.
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/updates` | Read update settings and persisted check/staging state, including the cluster rollout object when shared cluster storage is active; partially update release channel, automatic install, defer days, and minimum client versions |
| `POST` | `/api/{api_version}/server/{admin_path}/updates/check` | Check the configured release channel and persist a successful result |
| `POST` | `/api/{api_version}/server/{admin_path}/updates/apply` | Stage the eligible release and request a graceful restart; JSON body requires `{"confirm":"UPDATE"}`; returns `409 NOT_ELEVATED` with a manual command when the server cannot replace its installation |
| `POST` | `/api/{api_version}/server/{admin_path}/updates/dismiss` | Dismiss one available version for the authenticated administrator; JSON body: `{"version":"x.y.z"}` |
| `DELETE` | `/api/{api_version}/server/{admin_path}/logs/{type}` | Truncate an allowlisted non-audit log; audit logs are append-only |
| `GET` | `/api/{api_version}/server/auth/ldap` | List display names for enabled LDAP providers |
| `POST` | `/api/{api_version}/server/auth/ldap/{provider}/exchange` | Exchange a completed LDAP username-confirmation transaction for a session token |
| `GET` | `/api/{api_version}/server/auth/saml` | List display names for enabled SAML providers |
| `GET` | `/api/{api_version}/server/auth/oidc/{provider}` | Begin browser-based OIDC login; returns `redirect_url` and `request_id` |
| `POST` | `/api/{api_version}/server/auth/oidc/{provider}/callback` | Poll or consume a completed OIDC login using `request_id` and optional one-time `code` |
| `POST` | `/api/{api_version}/server/auth/external/username` | Complete first-login external account creation from the browser's short-lived pre-auth session |
| `GET` | `/api/{api_version}/server/auth/saml/{provider}/metadata` | Download public SP metadata for an enabled SAML provider |
| `GET`, `POST` | `/api/{api_version}/server/{admin_path}/security/auth/{oidc|ldap|saml}/providers` | List or create an external identity provider |
| `GET`, `PATCH`, `DELETE` | `/api/{api_version}/server/{admin_path}/security/auth/{oidc|ldap|saml}/providers/{provider}` | Read, update, or remove an external identity provider |
| `POST` | `/api/{api_version}/server/{admin_path}/security/auth/{oidc|ldap|saml}/providers/{provider}/test` | Run a bounded connection/configuration test for one provider |
| `GET` | `/api/{api_version}/server/{admin_path}/security/auth/saml/providers/{provider}/metadata` | Download this provider's SP metadata |
| `POST` | `/api/{api_version}/server/{admin_path}/security/auth/saml/providers/{provider}/certificate` | Regenerate the SP keypair or upload a matching certificate and private key |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/web/well-known` | Read-only supported-entry metadata; PATCH updates security.txt inputs with partial `contact` and RFC 3339 `expires` fields |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/security/settings` | Read or update the server security policy |
| `GET`, `PATCH` | `/api/{api_version}/server/{admin_path}/network/geoip` | Read GeoIP policy and per-database file, type, build epoch, and size metadata; update policy fields. PATCH rejects unknown fields with `400` and invalid values with `422`; omitted fields remain unchanged. |
| `GET`, `POST`, `PATCH`, `DELETE` | `/api/{api_version}/server/{admin_path}/roles[/{id}]` | List and manage regular-user roles by stable numeric ID. Custom-role deletion requires `replacement_role_id` and transactionally reassigns users. Built-in roles are immutable (`403`); invalid permissions or stale IDs return `422`, and duplicate names return `409`. |
| `GET`, `POST`, `DELETE` | `/api/{api_version}/server/{admin_path}/users/invites[/{id}]` | List, create, inspect, or revoke user invites |
| `GET`, `DELETE` | `/api/{api_version}/server/{admin_path}/moderation/users[/{id}]` | List, inspect, or delete regular user accounts |
| `POST` | `/api/{api_version}/server/{admin_path}/moderation/users/disable` | Suspend a regular user |
| `POST` | `/api/{api_version}/server/{admin_path}/moderation/users/enable` | Restore a suspended regular user |

Admin profile API routes also support TOTP and passkey status, enrollment, and revocation under `/api/{api_version}/server/{admin_path}/{username}/profile/security`. These routes act on the signed-in administrator's own profile. The OpenAPI document at `/api/{api_version}/server/swagger` describes the operations currently published by the server.

Password reset requests use `POST /api/{api_version}/server/auth/password/forgot` or the server-rendered `GET`/`POST /server/auth/password/forgot` form. With SMTP configured, the service emails a one-hour, single-use link at `/server/auth/password/reset/{token}`. The browser `GET` validates the token without consuming it; the CSRF-protected `POST` to the same path consumes it atomically. The API keeps the token in the JSON body at `POST /api/{api_version}/server/auth/password/reset`, never in its URL. Completing a reset changes the stored password and revokes the user's existing sessions. Responses do not disclose whether the submitted email belongs to an account.

Expired passwords and temporary passwords set by an administrator reset, invitation, or initial setup receive a restricted `must_change_password` session. Only logout, CSRF refresh, and the forced-change endpoint are available until completion. Submit `{"new_password":"…"}` with the restricted session and `X-CSRF-Token` to `POST /api/{api_version}/server/auth/password/change-required`; success returns `{"changed":true}` and rotates the session. The browser form is `GET`/`POST /server/auth/password/change-required` and redirects to the account dashboard after the same atomic password, history, and session update. The current password policy and configured history apply.

Username reminders use `POST /api/{api_version}/server/auth/username/forgot` or the server-rendered `GET`/`POST /server/auth/username/forgot` form. If the email belongs to an enabled admin or user and SMTP is configured, the username is sent to that mailbox. The response is the same whether the email matches an account or delivery succeeds.

## Authentication and scope

Public API routes work without a token. Send `Authorization: Bearer <token>` for private account data, server administration, and MCP. API session cookies do not identify a user; the anonymous owner cookie is used only to authorize that browser's own speed-test result. Invalid bearer credentials return `401`; a valid token without the required scope or ownership returns `403`.

Administrator and user API tokens use the `adm_` and `usr_` prefixes and a cryptographically random 32-character base62 suffix. Tokens are shown once and stored as SHA-256 hashes. Their scopes are `global`, `read-write`, `read`, or `agent`. Agent-scoped tokens can check their identity at `/api/{api_version}/server/auth/check` and are limited to their owner's agent registration and their own agent routes; all other routes reject them. API password login creates a named `login` token that expires after 24 hours. The operator token is generated into the private `secrets.yml` file and printed once on first creation. Setup also returns one administrator API token once; it authenticates to admin API routes and is stored as a SHA-256 hash. Metrics use separate `mtr_` credentials from `secrets.yml`; each authorizes only its matching metrics service and is not an account API token. Organization tokens are not enabled in CasSpeed.

Every GET route also accepts HEAD implicitly. HEAD follows the GET route's authentication and representation metadata, returns no body, and does not mutate product state or set cookies. CORS and `Allow` responses include HEAD wherever GET is supported.

External identity provider CRUD, connection tests, and certificate management require an administrator bearer token. OIDC client secrets, LDAP bind passwords, and SAML signing private keys are encrypted in `secrets.yml` and never returned by provider reads; responses include a `*_configured` flag instead. Browser administration can list, create, edit, remove, test, and manage SAML certificates. Automatically generated SAML certificates rotate daily when they are within 30 days of expiry; SP metadata publishes the current certificate after rotation. Administrators must provide updated metadata or the new certificate to IdPs that pin the SP certificate. LDAP test requests include bounded test-user credentials, which are used only for the test and are not stored. Test responses contain check status and bounded diagnostics, never provider credentials. The public LDAP and SAML provider-list endpoints return only enabled provider names and display names. Public SAML metadata is available only for enabled providers. User-facing OIDC, LDAP, and SAML routes are registered only while that provider family has at least one enabled provider; disabled-family routes are absent from the router and generated OpenAPI document. API login uses server-side transactions for five minutes; native clients poll the matching provider exchange route with the returned request ID. New external identities complete username selection in the browser before their transaction can be exchanged. OIDC, LDAP, and SAML login flows and SAML single logout are implemented.

## GraphQL

The read-only GraphQL endpoint is `/api/{api_version}/server/graphql`, with `/api/graphql` as an alias. Its `apiRoot`, `health`, and `sharedSpeedTest` query fields are derived from the OpenAPI operation IDs, parameter schemas, and success response schemas. The versioned API root returns the same discovery envelope and data as `/api/autodiscover`; GraphQL returns its typed `data` object, including URLs and CLI/agent version maps represented as ordered key/value entries. Health aliases collapse to the single `health` field. Health checks and stats use ordered `{name, status, message}` and `{name, value}` entries so dynamic keys remain representable. Authenticated, owner-scoped, stateful, binary, document, redirect, and compatibility reads remain REST-only; GraphQL does not accept credentials or visitor cookies. GraphQL errors include the REST error `code` and HTTP `status` in `extensions`. The schema has no mutations. GraphiQL is available at `/server/docs/graphql`. `make build`, `make release`, `make test`, and the Dockerfile build verify the committed API snapshots. After an intentional API contract change, review the generated output and promote snapshots with `docker run --rm -v "$PWD:/app" -w /app casjaysdev/go:latest go run ./src/apigen -output-dir /app`.

## MCP

The Streamable HTTP MCP endpoint is `/api/{api_version}/server/mcp`, with direct aliases `/api/mcp` and `/mcp`. Its tools are selected by MCP visibility metadata on the shared API route contract; authenticated CRUD operations are exposed to tokens whose scope and ownership permit them, while authentication, token management, cookie-writing preference imports, internal operations, and the MCP endpoint itself are excluded. Operator-only tools appear only for an administrator token. Binary response tools return base64 payloads. MCP uses the same bearer token, ownership checks, and scopes as REST. MCP requests use JSON-RPC 2.0 over `POST` with protocol revision `2026-07-28`, matching `MCP-Protocol-Version`, `Mcp-Method`, and `_meta` values. Browser origins must match the request origin or an explicit configured CORS origin; wildcard CORS does not authorize cross-origin MCP requests.

## Overlay network administration

Tor administration is available to an administrator bearer token at `/api/{api_version}/server/{admin_path}/network/tor`: `GET` returns status and settings, `PATCH` validates, saves, and applies settings, and `POST` to `/validate`, `/regenerate`, or `/restart` validates settings, creates a new onion identity, or restarts only the managed Tor process. Vanity search uses `GET`, `POST`, and `DELETE` at `/vanity`; apply a candidate with `POST /vanity/apply` and import external Tor v3 key files with multipart `POST /import`. The corresponding web interface is `/server/{admin_path}/network/tor` and requires an administrator session.

I2P administration is available to an administrator bearer token at `/api/{api_version}/server/{admin_path}/network/i2p`: `GET` returns runtime status and settings, and `PATCH` validates, saves, and applies settings. `POST` to `/validate`, `/restart`, or `/regenerate` validates settings, restarts the provider, or creates a new `.b32.i2p` identity. The corresponding web interface is `/server/{admin_path}/network/i2p` and requires an administrator session. Public autodiscovery includes an overlay hostname only when its `expose` setting is enabled and the service is healthy.

## Server administration APIs

`GET` and `PATCH /api/{api_version}/server/{admin_path}/branding` expose branding and SEO. PATCH accepts partial `branding` keys `title`, `tagline`, `description`, `favicon`, and `logo` plus partial `seo` fields matching configuration fields; omitted values remain unchanged. Unknown keys return `400`, invalid values return `422`. Branding images accept HTTPS URLs, existing asset names, or base64 `data:` URIs up to 256 KiB decoded. Larger data URIs return `413`. A data URI remains inline in the setting. The HTML form uploads with `logo_file`, `favicon_file`, and `og_image_file`; each upload is at most 256 KiB and is stored under `{data_dir}/assets/`.

Administrative requests use an `adm_` bearer token and are scoped under `/api/{api_version}/server/{admin_path}/`. Current API groups include server status and statistics, backup create/list/restore/download, branding, SSL/TLS and Let's Encrypt settings, email settings and templates, scheduler operations, public-page content, privacy and tracking settings, compliance and breach records, user moderation and invitations, network blocklists, Tor and I2P controls, and security allowlist, blocked-address, and account-lock controls. Allowlist responses include an `id` equal to the unpadded base64url encoding of the normalized CIDR; duplicate normalized CIDRs return `409`, and deleting an entry decodes and matches that exact normalized CIDR. Blocklist source management uses `POST /api/{api_version}/server/{admin_path}/network/blocklists/sources` and `PATCH` or `DELETE /api/{api_version}/server/{admin_path}/network/blocklists/sources/{id}`; source IDs are immutable path identifiers, and any PATCH body containing `id` returns `422`. `POST /api/{api_version}/server/{admin_path}/network/blocklists/update` updates all enabled sources, while `/update/{id}` updates one source; both accept optional `force` and synchronously return `{ "started": true, "results": [...] }`. Each result is `updated`, `error`, or `skipped` when its one-hour attempt interval has not elapsed. Fetch and parse errors use stable codes and generic messages without exposing feed response bodies, credentials, or filesystem paths. `force` bypasses only the attempt interval. SSL settings are available through `GET` and `PATCH .../ssl`; private key paths and DNS credentials are redacted in responses. `POST .../ssl/renew` forces managed certificate issuance or renewal and returns the resulting expiry time. The log API lists available files with `GET .../logs`, returns bounded entries with `GET .../logs/{type}?limit=100&offset=0`, downloads with `GET .../logs/{type}/download`, and truncates a non-audit log with `DELETE .../logs/{type}`. The page form also retains its CSRF-protected `POST .../logs/{type}/clear` action. Log names are allowlisted and reads are bounded; attempts to clear the append-only audit log return `403`. Consult the live OpenAPI document for exact schemas and currently mounted routes.
`GET .../ssl` returns only `enabled`, the writable `letsencrypt` fields (`enabled`, `email`, `challenge`, `dns_provider`, and `domains`), and read-only certificate source, expiry, last attempt, and sanitized error class. `PATCH .../ssl` rejects certificate paths, private keys, PEM, DNS credentials, and read-only metadata; changing the listener's `enabled` flag returns `202` and `restart_required: true`. Domain lists allow up to 100 unique valid public names; an empty list means the resolved FQDN plus all `DOMAIN` values. `POST .../ssl/renew` forces managed certificate issuance or renewal and returns the resulting expiry time, or a stable error class without secret or filesystem details.
The separate `GET .../ssl/dns-credentials` resource returns the selected provider, configured variable names with set state, known common-provider names that are not configured, and `validated_at`; it never returns values. `PATCH .../ssl/dns-credentials` requires `current_password`, stores only encrypted values, supports per-variable `null` removal and `clear: true`, and returns provider warning names without credentials. The browser form posts to `/server/{admin_path}/ssl/dns-credentials` with blank password fields, `clear`, and the current administrator password.

`POST /api/{api_version}/server/{admin_path}/backup/restore` requires `{ "backup_file": "…", "confirm": "RESTORE" }`. Encrypted archives also require `password` to verify the archive and `scheduled_backup_password` to set the unattended password for future backups. The endpoint verifies before accepting, returns `202`, then enters maintenance, stops the scheduler and writers, restores, and restarts the server. Passwords are never logged; the scheduled password is stored encrypted.

`DELETE /api/{api_version}/server/{admin_path}/backup/{id}` rejects deletion with `409 BACKUP_BASE_IN_USE` when a retained incremental names that full backup as its base; the response lists the dependent incremental IDs. Delete or replace those incrementals before deleting their base.

## Health and public server information

Health is available at `/server/healthz`, `/api/{api_version}/server/healthz`, and `/api/healthz`. The root `/healthz` alias is available only when `server.healthz.root.enabled` is enabled. Append `.json` or `.txt` to the server health paths for an explicit representation, or request `text/plain` through content negotiation. The health payload reports component state, including optional cache and overlay-network health, without disclosing secrets or filesystem paths. Probe results are refreshed by the scheduler every 30 seconds; requests read the latest cached snapshot and do not run probes. Its check order is database, cache, disk, scheduler, enabled Tor and I2P checks, then dataset checks in registration order. Successful health requests are omitted from request logs; failures remain logged. Public server information includes `/api/{api_version}/server/about`, `/api/{api_version}/server/privacy`, `/api/{api_version}/server/help`, `/api/{api_version}/server/terms`, `/api/{api_version}/server/dpo`, `/api/{api_version}/server/security/policy`, and `/api/{api_version}/server/security/thanks`.

When shared cluster storage is active, the health response's `cluster` object includes `enabled`, `status`, `primary`, `nodes`, and the local `role`; only healthy nodes with validated public URLs are advertised, ordered by node ID, with the lowest ID as primary. The response also includes `cluster_size`, `is_primary`, and `is_secondary`. A single-instance server does not advertise node URLs. The CLI uses these health fields for discovery and does not use `/api/autodiscover` for cluster membership.

`GET /api/{api_version}/server/cluster/identity` requires the global cluster API bearer key and returns this process's per-start instance ID, node ID, cluster ID, role, primary URL, and full primary join URL. Before a new primary initializes its cluster, its valid init-only environment key can authenticate this endpoint without being persisted by the identity lookup.

`POST /api/{api_version}/server/{admin_path}/nodes/join` accepts `{ "token", "version", "hostname" }` for the one-use node-token flow. Automated join sends `version` and `hostname` in the JSON body and the global cluster key as `Authorization: Bearer …`; both modes use the same version, hostname uniqueness, and encrypted bootstrap checks. The joining node's local HTML action is `POST /server/{admin_path}/nodes/add/join`, with form fields `primary_url`, `join_token`, and `csrf_token`; it requires an administrator session and same-origin CSRF validation. It validates the local Public URL, fetches the source payload, installs cluster configuration/secrets, registers its configured node identity, and restarts once. Version mismatch returns `409` without consuming the token. Invalid, expired, or already-used tokens are rejected; a token consumed by the source cannot be reused after a transfer failure.

`PUT /api/{api_version}/server/{admin_path}/nodes/api-key` replaces the global cluster API key with a 64–512 character printable ASCII value and stores only its SHA-256 hash. The request body is `{ "key": "…" }`; the response never returns the key. `DELETE` on the same route removes it without removing existing cluster members. The Nodes page provides the same set/remove action and warns while a key is enabled. Both operations create `cluster.api_key_set` or `cluster.api_key_removed` audit events.

Metrics are available when `server.metrics.enabled` is true at `/api/{api_version}/server/metrics[/{service}]`, `/server/metrics[/{service}]`, and `/api/metrics[/{service}]`. The root `/metrics[/{service}]` alias is mounted only when `server.metrics.root.enabled` is true. Services are `prometheus`, `grafana`, and `loki`. Unless unauthenticated access is explicitly enabled, each service requires its own `mtr_` bearer token from `server.metrics.auth.tokens.{service}` in `secrets.yml`; a token for one service does not authorize another. The admin interface provides a separate metrics overview page.

## Autodiscovery

`GET /api/autodiscover` is unversioned so clients can discover the server's current API version before choosing a versioned route. It returns the standard JSON envelope with `ok: true` and a `data` object containing `name`, `version`, `api.current_version`, `urls`, `onion`, `i2p`, `cli_versions`, `cli_min_version`, `agent_versions`, and `agent_min_version`. `urls` contains deduplicated public origins on clearnet requests; a Tor request receives only its current onion origin. Overlay addresses are exposed in their own fields only when configured. Each available CLI or agent version entry includes its version and SHA-256. The response does not publish admin paths, secrets, settings, or a configuration schema.

`GET /api/{api_version}/` is the versioned API-root alias for the same discovery envelope. The root and health API mounts derive their method, path, and response metadata from the shared operation registry; the canonical health response also supplies GraphQL's `health` field.

CLI release binaries are served at `GET /api/{api_version}/cli/binaries/{filename}` from the operator-provisioned CLI release directory. The handler verifies the binary against `sha256.txt`; downloads are public unless `cli.binary_download.require_auth` is enabled. The CLI discovers the active API version and release checksums through `/api/autodiscover` before downloading.

## Representations

API responses default to JSON. An API request with `Accept: text/plain`, a recognized non-interactive HTTP-tool user agent, or a `.txt` suffix returns plain text; when both JSON and text are accepted, their valid `q` values determine the representation and ties default to JSON. User-agent detection applies when `Accept` is absent or `*/*`; an explicit unsupported media type does not trigger HTTP-tool text output. A `.txt` suffix takes precedence over headers. Object responses print an `OK:` message followed by fields in JSON model order, nested fields use dot notation, and lists print an item count followed by their entries. Error responses use `ERROR: CODE: message` and retain the JSON response's HTTP status. Binary successes such as image exports keep their original media type and bytes for negotiated text requests; requesting their `.txt` form returns 404. Health endpoints keep their dedicated flat `key: value` text format.
