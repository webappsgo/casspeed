# CasSpeed — Project Idea

## Project description

CasSpeed is a self-hosted, privacy-respecting internet speed testing service and a free, open-source alternative to commercial speed test sites. Home users, network administrators, and developers use it to measure and track connection quality without advertisements or paid feature gates. Optional analytics is administrator-configured and collected only after visitor consent.

## Project variables

project_name: casspeed
project_org: casapps
internal_name: casspeed
internal_org: casapps
api_version: v1

## Business logic

### Product scope & non-goals

Component: agent

- Measure download and upload throughput, latency, jitter, and packet loss.
- Use parallel connections for representative throughput measurements and show live progress through ping, download, and upload phases.
- Test duration is configurable, with a default of 10 seconds per phase.
- Let anonymous visitors run tests. Anonymous results are retained for a configurable period, 30 days by default; anonymous visitors cannot keep account history.
- Let registered users keep test history, associate tests with named devices, and use API tokens for automation.
- Let registered users install the CasSpeed agent on their own machines, authorize each agent with a scoped token, run CasSpeed measurements from each machine, and report those results over time. Users can review each machine's historical measurements in their account dashboard and revoke an agent independently.
- `/users/agents` — **My Machines:** list the signed-in user's agents, latest measurement and connection status; explains agent setup and creates a new agent credential.
- `/users/agents/{name}` — **Machine History:** show one agent's identity, connection status, and measurement history; lets its owner edit its display name or tags, regenerate its credential, or remove it and its history.
- Let registered users protect their accounts with TOTP or passkeys, use one-time recovery codes, export their personal data, and request account deletion with a 24-hour cooling-off period and an authenticated cancellation window.
- Let a test owner, including an anonymous visitor for the active session's result, explicitly create a shareable result page and export it as PNG or SVG. Shared pages provide social preview metadata.
- PNG and SVG exports use the same styling as the shared result page.
- Provide a command-line client with an interactive terminal interface for speed tests, health, history, sharing, login, authenticated API requests, administrator settings, and updates, with live test progress.
- All product features are free. The product has no advertisements or feature gating. Optional analytics is consent-gated as specified in AI.md.
- Speed testing has no required external API dependency.
- Organizations and custom domains are not part of the product scope.

### Homepage

- **Title:** `app_name`
- **Description:** The configured branding tagline, falling back to the localized speed-test description.
- **Sections:**
  - **ID:** `speed-test`
  - **Title:** Localized internet speed-test title.
  - **Component:** `Speed test`

### UI components

- **Speed test:** The functional internet speed-test experience, including live latency, download and upload measurements, progress, results, explicit sharing, and the no-JavaScript upload fallback.

### Roles & permissions

- **Anonymous visitor:** run tests and view their immediate results in the originating browser session; may explicitly create a share link; cannot retain account history.
- **Regular user:** manage their own profile, account security, devices, API tokens, test history, and personal-data export or deletion; create and manage shares for tests they own.
- **Agent:** a user-authorized installation on a user's machine that reports its own speed-test measurements; it cannot access another user's data or perform server administration.
- **Server admin:** configure and administer the service using the mandatory server administration features in AI.md.
- Users cannot read or change another user's private account data, devices, tokens, or history.

### Data model & sensitivity

- **Speed test:** identifier, optional user and device association, timestamp, download/upload Mbps, ping/jitter milliseconds, packet loss, hashed client IP, user agent, server identifier, optional share code, and share-view count. Results may be anonymous or associated with an account. Unshared results are visible only to the originating anonymous session or owning account; shared results expose only fields allowed by the owner's preference.
- **Agent measurement:** an agent belongs to one user and represents one of that user's machines. It reports machine identity and periodic system measurements plus download/upload throughput, latency, jitter, and packet loss, which the owner can view as history for that machine. Agent credentials and measurements are private to the owning user; removing or revoking an agent prevents further reporting and removes its history.
- **User:** identifier, username, email address, public-profile visibility, and whether the username may appear on shared results. Account email and non-public profile fields are private. Passwords, TOTP secrets, passkey credentials, and recovery codes are protected authentication data. Public profile fields follow the profile visibility controls required by AI.md PART 34; the PART 34 default is public, and a user may make their profile private.
- **Device:** identifier, owning user, user-defined name, and last-seen time. Device records are private to their owner.
- **API token:** identifier, owning user, name, hashed user token, and last-used time. The raw token is a secret and is never stored or shown again after creation. Tokens follow the format required by AI.md PART 11.
- **Share:** an eight-character base62 code associated with a result; valid only while the result exists. A share may expose only the result fields permitted by the owner's sharing preference.
- Speed-test result records never store a plaintext client IP; they retain only a one-way hash. AI.md requires resolved full client IPs in operational access/security logs and rate-limit/audit records, so those operational records follow the logging rules in AI.md. A queued deletion request keeps the account usable during the 24-hour cooling-off period; after processing, account data is deleted, subject only to the narrowly scoped anonymized retention rules in AI.md. Anonymous results expire according to configured retention; authenticated history has no automatic expiry. Device names are user-defined and 1–64 characters long.

### Trust boundaries & external services

- Internet clients and all request data are untrusted, including forwarded-address headers unless the deployment explicitly trusts the forwarding proxy.
- The service operator controls the host, configuration, database, and server-admin account. Regular users control only their own account data.
- The speed-test service does not depend on external APIs or remote test servers; measurement traffic is handled by the CasSpeed server itself.
- Users may submit API tokens from automation clients. Tokens grant access only to the owning user's permitted resources and must be revocable.
- Agent installations are untrusted clients. Their credentials grant access only to registering and reporting measurements for the owning user's agent records; users can revoke those credentials without changing their account credentials.

### Threat model & abuse cases

- **Protected assets:** account credentials, API tokens, private test history, device records, database contents, server availability, and the integrity of reported measurements.
- **Threats:** credential stuffing, account enumeration, token theft, share-code guessing, history scraping, forged proxy headers, malformed inputs, oversized uploads, and resource exhaustion through concurrent or repeated tests.
- **Required outcomes:** authentication failures do not reveal account existence; tokens and passwords are not stored in recoverable form; private history is owner-scoped; share codes are unguessable and reveal only shareable fields; request and test resources are bounded; client IP privacy is preserved; input and output are validated for their use context.
- **Operational failure:** unavailable storage or measurement resources must produce a safe error without exposing internal details or corrupting saved results.

### Security decisions & exceptions

- Client IP privacy is a product requirement for speed-test result data: only a one-way hash may be persisted there. Operational logging follows AI.md's explicit requirement to record the resolved full client IP for access, security, rate-limit, and audit purposes.
- Sharing is opt-in per result and does not make the owner's private account history public.
- SAML service-provider support uses `github.com/supatype/saml` v0.7.0, maintained at [github.com/supatype/saml](https://github.com/supatype/saml), rather than upstream `github.com/crewjam/saml`. The fork documents namespace binding for signed assertion identity and attributes, replay checks, and fixes addressing Go advisory GO-2026-6909 ([official advisory](https://pkg.go.dev/vuln/GO-2026-6909)); retain the `govulncheck` gate and reassess this choice if upstream publishes a fixed release.
- There are no intentional security exceptions or weaker compatibility modes.

### API routes

The API version is `v1`. There is no external-service compatibility API.

| Method and route | Auth | Purpose | Request / response | GraphQL field | Browser page |
|---|---|---|---|---|---|
| `POST /api/v1/speed-tests` | Anonymous or authenticated | Start a test | Empty request; returns a test identifier, initial state, and the server-configured duration, thread count, and chunk size | - Write | `GET /` starts and displays the test |
| `GET /api/v1/speed-tests/{id}/status` | Originating anonymous session or owning account | Stream live phase and progress updates over WebSocket | Test identifier; progress events | - Authenticated | `GET /speed-tests/{id}` displays progress |
| `GET /api/v1/speed-tests/{id}/download` | Originating test session | Supply download measurement data | Test identifier and transfer parameters; returns bounded test bytes | - Binary | Machine-only transfer endpoint used by the test page |
| `POST /api/v1/speed-tests/{id}/uploads` | Originating test session | Receive upload measurement data | Test identifier and bounded payload; returns accepted byte count and timing | - Write | Machine-only transfer endpoint used by the test page |
| `GET /api/v1/speed-tests/{id}` | Originating anonymous session or owning account | Retrieve an unshared result | Test identifier; returns the owner's result | - Authenticated | `GET /speed-tests/{id}` |
| `GET /api/v1/speed-tests` | Authenticated user | List the current user's history with pagination | Optional `limit` (1–100, default 50) and `offset` (0 or greater, default 0); returns result summaries and `{limit, offset, has_more}` metadata | - Authenticated | `GET /history` |
| `POST /api/v1/speed-tests/{id}/shares` | Originating anonymous session or owning account | Explicitly create a share for a result | Sharing preference; returns the share code and URL | - Write | Share form on `GET /speed-tests/{id}` |
| `GET /api/v1/shares/{code}` | Public | Retrieve fields allowed on a shared result | Share code; returns public result data | `sharedSpeedTest` | `GET /shares/{code}` |
| `GET /api/v1/shares/{code}/images/png` | Public | Export a shared result image | Share code; returns PNG image bytes | - Binary | Linked from `GET /shares/{code}` |
| `GET /api/v1/shares/{code}/images/svg` | Public | Export a shared result image | Share code; returns SVG image bytes | - Binary | Linked from `GET /shares/{code}` |
| `GET /api/v1/server/contact` | Public | Describe the public contact form and issue a fresh challenge | Contact form fields, CAPTCHA challenge, security URL, and abuse contact | - Stateful | `GET /server/contact` |
| `POST /api/v1/server/contact` | Public | Submit or confirm a rate-limited contact report | Contact report fields and review token for confirmation | - Write | `GET /server/contact` |
| `POST /api/v1/server/{admin_path}/network/tor/restart` | Server administrator bearer token | Restart the managed Tor process while the server continues serving requests | Empty request; returns `202` when accepted or `503` when Tor is unavailable | - Write | `POST /server/{admin_path}/network/tor/restart` |
| `POST /api/v1/server/{admin_path}/compliance/report` | Server Admin bearer token | Queue an immutable compliance report | Optional `{"standard":"gdpr"}`; returns `202` with `report_id` and `status: queued` | - Write | `GET /server/{admin_path}/compliance` |
| `GET /api/v1/server/{admin_path}/compliance/report/{report_id}` | Server Admin bearer token | Read an immutable compliance report | Returns `202` while queued or running, `200` with `{id, generated_at, standards, scores, findings}`; `scores` is keyed by standard and contains `score`, `pass`, `partial`, `fail`, `not_assessed`, and findings contain `control_id`, `standard`, `requirement`, `status`, `severity`, `evidence_source`, `evidence`, and `remediation`; returns `500 REPORT_FAILED` on generation failure or `404` when unknown or expired | - Authenticated | `GET /server/{admin_path}/compliance` |
| `GET /api/v1/server/{admin_path}/compliance/breaches` | Server Admin bearer token | List breach records | Empty request; returns `{ "ok": true, "breaches": [...] }` | - Authenticated | `GET /server/{admin_path}/compliance/breaches` |
| `POST /api/v1/server/{admin_path}/compliance/breaches` | Server Admin bearer token | Report a breach | `{ occurred_at, discovered_at, severity, type, summary, description, affected_data, affected_count?, detection_method, containment? }`; returns `201` with opaque breach ID and status `detected` | - Write | `POST /server/{admin_path}/compliance/breaches` |
| `GET /api/v1/server/{admin_path}/compliance/breaches/{breach_id}` | Server Admin bearer token | Read one breach | Breach ID; returns the breach record or `404` | - Authenticated | `GET /server/{admin_path}/compliance/breaches/{breach_id}` |
| `PATCH /api/v1/server/{admin_path}/compliance/breaches/{breach_id}` | Server Admin bearer token | Update the breach lifecycle and notes | Optional `{ status, containment?, root_cause?, remediation? }`; each note is at most 4000 characters; returns updated ID/status, rejects backward transitions with `422 INVALID_TRANSITION` | - Write | `POST /server/{admin_path}/compliance/breaches/{breach_id}` |
| `POST /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/investigate` | Server Admin bearer token | Start breach investigation | Empty JSON object; returns the updated breach | - Write | `POST /server/{admin_path}/compliance/breaches/{breach_id}/investigate` |
| `POST /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/contain` | Server Admin bearer token | Mark the breach contained | Empty JSON object; returns the updated breach | - Write | `POST /server/{admin_path}/compliance/breaches/{breach_id}/contain` |
| `POST /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/notify` | Server Admin bearer token | Snapshot active deliverable recipients and queue breach notices | Empty JSON object; returns the updated breach and aggregate notification counts | - Write | `POST /server/{admin_path}/compliance/breaches/{breach_id}/notify` |
| `POST /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/resolve` | Server Admin bearer token | Resolve the breach | Empty JSON object; returns the updated breach | - Write | `POST /server/{admin_path}/compliance/breaches/{breach_id}/resolve` |
| `GET /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/affected` | Server Admin bearer token | Read aggregate affected-user and notification status summary | Breach ID; returns estimated count, category names, and queued/sent/failed counts only, never identities | - Authenticated | `GET /server/{admin_path}/compliance/breaches/{breach_id}` |
| `GET /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/timeline` | Server Admin bearer token | Read breach timeline events | Breach ID; returns timeline events | - Authenticated | `GET /server/{admin_path}/compliance/breaches/{breach_id}` |
| `GET /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/report` | Server Admin bearer token | Download an authority report draft | `authority` must name an enabled standard; `format` is `json` (default) or `md`; returns a no-store draft and audits generation; no external filing occurs | - Authenticated | `GET /server/{admin_path}/compliance/breaches/{breach_id}/report` |
| `GET /api/v1/users/agents` | Authenticated user account token | List the current user's machines and latest agent status | Paginated agent summaries; never returns token material | - Authenticated | `GET /users/agents` |
| `POST /api/v1/users/agents` | Authenticated user account token | Create an agent credential and connection instructions | Agent name and registration-window choice; returns the token once | - Write | Add-agent form on `GET /users/agents` |
| `GET /api/v1/users/agents/{name}` | Authenticated user account token | Retrieve one of the user's machine details and latest measurement | Machine details and latest reported values | - Authenticated | `GET /users/agents/{name}` |
| `PATCH /api/v1/users/agents/{name}` | Authenticated user account token | Update a machine's display name or tags | Updated agent fields | - Write | Edit controls on `GET /users/agents/{name}` |
| `DELETE /api/v1/users/agents/{name}` | Authenticated user account token | Revoke and remove a machine and its measurement history | Empty request; returns deletion status | - Write | Remove confirmation on `GET /users/agents/{name}` |
| `POST /api/v1/users/agents/{name}/token` | Authenticated user account token | Replace a machine's credential | Returns the new token once; prior credential is revoked | - Write | Regenerate-token control on `GET /users/agents/{name}` |
| `GET /api/v1/users/agents/{name}/metrics` | Authenticated user account token | Retrieve the machine's measurement history | Paginated time series of speed-test and machine measurements | - Authenticated | Charts and history on `GET /users/agents/{name}` |
| `POST /api/v1/users/agents/register` | Agent's `usr_` token with scope `agent` | Register the machine using its one-time registration credential | Machine identity and collection interval; returns assigned agent identity | - Write | Machine-only agent operation |
| `POST /api/v1/users/agents/heartbeat` | Registered agent's `usr_` token with scope `agent` | Update machine liveness and health | Uptime, interval, version, and update status | - Write | Machine-only agent operation |
| `POST /api/v1/users/agents/report` | Registered agent's `usr_` token with scope `agent` | Submit buffered speed-test and machine measurements | Bounded batch of timestamped samples | - Write | Machine-only agent operation |
| `GET /api/v1/users/agents/agent/binaries/casspeed-agent-{os}-{arch}` | Agent bearer token | Download the matching agent binary for self-update | OS and architecture; streams the binary when available | - Binary | Machine-only agent operation |

The authentication, profile, device, token, and remaining server-administration routes are defined by AI.md's required server features and selected PART 34; this inventory lists the CasSpeed-specific speed-test, agent, and Tor restart APIs exposed by this product.

### Page routes

| Path | Method | Description |
|---|---|---|
| `/server/healthz` | GET | Show public server health, including current service and cluster status when configured |
| `/server/contact` | GET | Render the public contact form and issue a form challenge |
| `/server/contact` | POST | Submit or confirm a public contact report; uses Post/Redirect/Get |
| `/server/{admin_path}/backup` | GET | List server backups and show backup status and retention settings |
| `/server/{admin_path}/backup` | POST | Start the selected administrative backup action |
| `/server/{admin_path}/logs` | GET | View and filter server logs; refresh manually to load newer entries |
| `/server/{admin_path}/compliance/breaches` | GET | List active breaches and breach history; render the authority-report selector |
| `/server/{admin_path}/compliance/breaches` | POST | Report a breach from the form (`severity`, `type`, `summary`, `description`, `affected_data`, `detection_method`, `occurred_at`, `discovered_at`; optional `affected_count`, `containment`); posts to the matching API create route |
| `/server/{admin_path}/compliance/breaches/{breach_id}` | GET | Show aggregate affected counts, category names, notification counts and timeline; render lifecycle/note and action forms |
| `/server/{admin_path}/compliance/breaches/{breach_id}` | POST | Update `status`, `containment`, `root_cause`, and `remediation` from the detail form; paired API `PATCH /api/v1/server/{admin_path}/compliance/breaches/{breach_id}` |
| `/server/{admin_path}/compliance/breaches/{breach_id}/investigate` | GET | Show the selected breach detail and investigation actions |
| `/server/{admin_path}/compliance/breaches/{breach_id}/investigate` | POST | Start investigation from the detail action form; paired API `POST /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/investigate` |
| `/server/{admin_path}/compliance/breaches/{breach_id}/contain` | POST | Mark a breach contained from the detail action form; paired API `POST /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/contain` |
| `/server/{admin_path}/compliance/breaches/{breach_id}/notify` | POST | Queue individual-user notices from the detail action form; paired API `POST /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/notify` |
| `/server/{admin_path}/compliance/breaches/{breach_id}/resolve` | POST | Resolve a breach from the detail action form; paired API `POST /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/resolve` |
| `/server/{admin_path}/compliance/breaches/{breach_id}/report` | GET | Download the authority report draft selected by the detail page (`authority` and `format=json\|md`); paired API `GET /api/v1/server/{admin_path}/compliance/breaches/{breach_id}/report` |
| `/server/{admin_path}/setup/recovery` | POST | Complete the token-authorized primary-admin recovery flow |
| `/users/agents` | GET | List the signed-in user's agents, latest measurements, and connection status |
| `/users/agents` | POST | Create an agent credential and show it once; paired API `POST /api/v1/users/agents` |
| `/users/agents/{name}` | GET | Show an owned agent's details and measurement history |
| `/users/agents/update` | POST | Update an owned agent's display name or tags; paired API `PATCH /api/v1/users/agents/{name}` |
| `/users/agents/token` | POST | Regenerate an owned agent's credential and show it once; paired API `POST /api/v1/users/agents/{name}/token` |
| `/users/agents/remove` | GET | Confirm removal of an owned agent and its measurement history |
| `/users/agents/remove` | POST | Remove an owned agent and its measurement history; paired API `DELETE /api/v1/users/agents/{name}` |
| `/server/{admin_path}/agents` | GET | List agents for server administration |
| `/server/{admin_path}/agents/{name}` | GET | Show an agent's administrative details and measurements |
| `/server/{admin_path}/agents/add` | GET | Render the administrator's agent enrollment form |
| `/server/{admin_path}/agents/add` | POST | Enroll an agent from the administrator interface; paired API `POST /api/v1/server/{admin_path}/agents` |
| `/server/{admin_path}/agents/update` | POST | Update an agent from the administrator interface; paired API `PATCH /api/v1/server/{admin_path}/agents/{name}` |
| `/server/{admin_path}/agents/token` | POST | Regenerate an agent credential from the administrator interface; paired API `POST /api/v1/server/{admin_path}/agents/{name}/token` |
| `/server/{admin_path}/agents/remove` | GET | Confirm administrative agent removal |
| `/server/{admin_path}/agents/remove` | POST | Remove an agent and its measurements from the administrator interface; paired API `DELETE /api/v1/server/{admin_path}/agents/{name}` |
