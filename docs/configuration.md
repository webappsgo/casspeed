# Configuration

CasSpeed reads `server.yml` from its configuration directory and applies built-in defaults to omitted settings. Keep `server.yml` and `secrets.yml` private. Do not commit runtime configuration or copy secret values into support requests.

If only the legacy `server.yaml` exists, startup migrates it to `server.yml`. The merged configuration applies built-in defaults, `server.yml`, `.yml`/`.yaml` files in `server.d/` in byte-wise filename order, generated `server.d/cluster.yml` in Cluster Mode, `secrets.yml`, every-start environment variables, then command-line flags. `cluster.yml` always follows hand-written drop-ins. Maps merge recursively; lists replace lower values except LDAP, OIDC, and SAML provider lists, which merge by `name`. Hidden files, backups, other extensions, and subdirectories are ignored. A symlinked `server.d/` directory is followed; an individual symlinked drop-in may target any location and is read-only. Configuration files are secured to mode `0600` and `server.d/` to `0700`; safe read-only files can be used with a warning.

`server.yml` is the base configuration. `server.d/` contains optional operator-managed overrides, with no prescribed file-per-feature layout. Credentials belong in `secrets.yml`. The only file the server generates in `server.d/` is `cluster.yml`. A malformed or invalid higher-layer setting falls through to the next lower usable value; reload keeps the last good copy of an unparseable file. Duplicate scalar keys are ignored with a warning. Empty values act as unset unless the setting explicitly defines an empty value. The server logs loaded drop-ins and identifies the winning source at debug level without logging secret values. An individual symlinked drop-in is never modified; UI, API, setup, or CLI changes to a value it supplies are refused with the file path.

When a defined setting is invalid, the server emits one warning with the source file, YAML line, and dotted key. Warning messages never include the configured value. Typed list and map members are checked against the YAML schema; invalid members are defaulted or omitted while valid siblings remain active. Unknown keys are ignored with one source-aware warning and are never deleted. Settings from legacy area files remain ordinary drop-ins after the `yaml.d/` migration.

Recognized legacy keys are renamed in place in the file where they occur, with a byte-for-byte `.bak` copy. The server never splits `server.yml`, moves settings between config files, or writes generated area files. Credential values found outside `secrets.yml` are the exception: they are moved to `secrets.yml` and removed from their source after a backup. Admin, CLI, setup, and API changes target the file that currently supplies the setting; only the changed key is updated, and unrelated keys, ordering, and comments are preserved. Environment- or flag-sourced settings are read-only and identify their source.

Legacy-key migration follows the merged file priority: an existing canonical value wins, and lower-priority legacy source keys are left untouched when a higher-priority file already defines the destination. Unknown children under the legacy logging and cookie-consent sections are warned about and retained. Legacy DNS credentials are migrated only after validation and remain encrypted in `secrets.yml`; conflicting DNS provider aliases are preserved and reported through the degraded configuration health check.

The coordinated-disclosure policy is `server.pages.security_policy` in the merged configuration. CAPTCHA secrets remain in `secrets.yml`.

The watcher observes `server.yml`, `server.d/`, `secrets.yml`, and `{data_dir}/assets/`. Valid edits are merged and applied without restarting where supported; listener, database, and SSL setting changes are reported as restart-required. Invalid YAML retains that file's last known-good contents. Branding assets are read from disk when requested, and TLS certificates are selected from disk for each handshake, so replacing those files takes effect without a process restart. SMTP configuration is rebuilt when the watched configuration changes.

Security log records honor the configured `server.logs.security.format` (`fail2ban`, `syslog`, `cef`, `json`, or `text`) in the local and remote stream. Security events are emitted at INFO level independently of the general application log threshold.

`debug.log` is created only when `server.logs.debug.enabled` is true or runtime debug logging is enabled. Debug records use the configured text or JSON format, rotate and close with the other log files, and are not duplicated into `server.log` or stdout. Remote debug forwarding remains independently controlled by each sink's `forward_debug` option. Request query logging redacts credential-bearing parameter names and suppresses malformed query strings entirely.

## Paths and listener

Command-line path flags take precedence over their matching environment variables, which take precedence over operating-system defaults:

| Flag | Environment variable |
|---|---|
| `--config` | `CONFIG_DIR` |
| `--data` | `DATA_DIR` |
| `--cache` | `CACHE_DIR` |
| `--log` | `LOG_DIR` |
| `--backup` | `BACKUP_DIR` |
| `--pid` | `PID_FILE` |
| `--address` | `LISTEN` |
| `--port` | `PORT` |
| `--mode` | `MODE` |
| `--baseurl` | — |
| `--i2p` | `I2P_ENABLED` |
| `--color` | `CASSPEED_OUTPUT_COLOR` (configuration fallback) |

`DATABASE_DIR` selects the SQLite database directory. `CASSPEED_OUTPUT_COLOR` overrides `output.color`; `--color` has the highest priority unless `NO_COLOR` is non-empty, which disables color and emojis unconditionally. `CASSPEED_OUTPUT_EMOJI` overrides `output.emoji` with the application's boolean values when `NO_COLOR` is unset. `output.color` accepts `auto` or the application's truthy/falsy values, defaulting to `auto`. `output.emoji` can explicitly enable or disable terminal emojis; when omitted, emojis are enabled on a capable TTY. `TERM=dumb` always disables emojis and configured color; `--color=on` can restore ANSI color under `TERM=dumb` only when `NO_COLOR` is unset. Pipes and files remain uncolored and emoji-free. The default listener is `[::]`; the port is chosen from the 64xxx range. The Docker entrypoint supplies its container listener address and port. `server.mode` accepts `production`, `development`, or `debug`; debug mode never bypasses authentication or authorization.

## Application modes and debug diagnostics

The effective application mode is selected in this order: `--mode`, `MODE`, `server.mode` in `server.yml`, then `production`. The `--mode` and `MODE` values accept `production`/`prod`, `development`/`dev`/`devel`, or `debug`. The YAML setting accepts the canonical values `production`, `development`, and `debug`.

The debug flag is resolved separately. An explicit `--debug` enables diagnostics; otherwise a non-empty `DEBUG` value overrides the mode default and accepts the application's boolean values, including `false`. If `DEBUG` is unset or empty, `debug` mode enables diagnostics by default, while `production` and `development` leave them off. Thus `MODE=debug DEBUG=false` selects debug mode with diagnostics disabled, and `MODE=production DEBUG=true` enables diagnostics in production. `server.debug.*` contains diagnostic settings; it cannot enable the debug flag. Debug diagnostics never disable authentication, authorization, or other security checks.

These are the six supported combinations of application mode and debug flag:

| State | Mode | Debug flag |
|---|---|---|
| Production | `production` | Off |
| Production with diagnostics | `production` | On |
| Development | `development` | Off |
| Development with diagnostics | `development` | On |
| Debug mode with diagnostics off | `debug` | Off |
| Debug mode with diagnostics | `debug` | On |

In SQLite mode, both `{db_dir}/users.db` and `{db_dir}/server.db` are used. `users.db` stores accounts, tokens, speed-test results, and other user-owned application data. `server.db` stores server-owned state such as admin sessions, rate limits, notifications, security reports, generated application secrets, cluster records, scheduler tasks and history, update-check state, backup metadata, and the database audit mirror. Each database uses a single immediate-transaction writer connection and a query-only reader pool; `server.database.max_open` sets the reader-pool size (default 8). SQLite uses WAL, `synchronous=NORMAL`, and a 10-second busy timeout. Rate-limit counters and token/session activity are held in memory and flushed every 30 seconds and during shutdown. On startup, legacy server-owned tables found in `users.db` are copied transactionally to `server.db`, verified, and removed from `users.db`; the legacy `{db_dir}/speedtest.db` is copied to `users.db` and retained. PostgreSQL, MySQL/MariaDB, and MSSQL use a shared remote database for application and scheduler state, with driver-specific table prefixes and migrations. The remote-store implementations also seed and reconcile shared configuration and use revision checks for concurrent updates. libSQL uses the remote-only `libsql-client-go` connector; the application schema and scheduler tables are stored in the same remote database. Cluster support is limited to PostgreSQL, MySQL/MariaDB, or MSSQL with the required shared cache. Review the current deployment and cluster sections for features that still need end-to-end verification.

`server.baseurl` sets the URL path prefix for pages, APIs, and static files. It defaults to `/`; for example, `/myproject` serves the app below `/myproject/`. `--baseurl /myproject` overrides the configuration. For requests from a trusted reverse proxy, `X-Forwarded-Prefix`, then `X-Forwarded-Path`, then `X-Script-Name` take precedence over the configured value. The server strips the prefix from matching incoming paths and includes it in generated links and redirects. Invalid values fall back to `/` with a warning. When starting without an HTTP request, the banner uses the configured prefix only.

In the Docker image, `CONFIG_DIR` defaults to `/config/casspeed` and `DATA_DIR` to `/data/casspeed`. The entrypoint defaults `LISTEN` to `[::]` and `PORT` to `80`, enables `--debug` when `DEBUG` is `true`, `yes`, `1`, `on`, or `enable` (case-insensitive), and forwards additional arguments to the server process.

## Symlinked paths

App-owned directories and files may be symlinks to operator-selected targets. Startup follows and logs those paths, applies the required permissions to directory and file targets, and writes files through links without replacing them. A dangling directory link is created at its target. Recursive permission repair does not follow symlinks found inside an app tree; individual configuration drop-in links are read-only, and linked assets cannot be replaced or deleted through the admin panel. SQLite database paths are resolved before opening so WAL files stay beside the target database.

## Environment variables

| Variable | When it applies | Description |
|---|---|---|
| `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`, `BACKUP_DIR`, `PID_FILE` | Every startup | Override the matching directory or PID file path; the matching CLI flag takes precedence |
| `DATABASE_DIR` | Every startup | SQLite database directory |
| `CASSPEED_OUTPUT_COLOR`, `CASSPEED_OUTPUT_EMOJI` | Every startup | Terminal output preferences; ignored when `NO_COLOR` is non-empty |
| `PORT`, `LISTEN`, `MODE` | Every startup | Listener port, listener address, and runtime mode; CLI flags take precedence |
| `DEBUG` | Every startup | Non-empty boolean override for debug diagnostics; takes precedence over the `debug` mode default, while `--debug` takes precedence over `DEBUG`; an empty value is treated as unset |
| `DOMAIN` | Every startup | Comma-separated public hostnames for URL and origin resolution |
| `I2P_ENABLED` | First run | Seed the initial `server.i2p.enabled` value; later starts use saved configuration |
| `NO_COLOR`, `TERM` | Every startup | Control terminal color output; `TERM=dumb` disables ANSI output |
| `LC_ALL`, `LANG` | CLI | Select the CLI output language when `--lang` is not provided |
| `SHELL` | Server CLI completion generation | Choose the shell when running `casspeed --shell completions` without a shell argument; defaults to Bash |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | First run | Seed initial email delivery settings; later starts use saved configuration |
| `SMTP_PASSWORD` | First run | Seed the initial SMTP credential in `secrets.yml` |
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | First run | Seed initial branding values in `server.yml`; later starts use saved configuration |
| `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` | First run | Seed the separate database fields when `DATABASE_URL` is unset; `DB_PASSWORD` is saved in `secrets.yml`; `DATABASE_DRIVER` is a deprecated alias of `DB_TYPE` |
| `DATABASE_URL` | First run | Seed `server.database.url`; the URL scheme selects the driver, and credential-bearing URLs are saved in `secrets.yml` |
| `CACHE_URL` | First run | Seed `server.cache.url`; the URL scheme selects the cache type and saved settings win on later starts |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | First run | Seed separate cache fields when `CACHE_URL` is unset; `CACHE_PASSWORD` is saved in `secrets.yml` |
| `CASSPEED_BACKUP_PASSWORD` | Restore command | Optional one-command password for an encrypted archive; the server's scheduled backup password is stored in `secrets.yml` |
| `CASSPEED_BACKUP_PASSWORD_NEW` | Encrypted restore command | Required non-interactive value for the new scheduled-backup password; it is stored encrypted in `secrets.yml` after restoring |
| `CASSPEED_TOKEN` | CLI | Fallback API token after `--token` and `--token-file`, before the saved user token |
| `CASSPEED_SERVER_PRIMARY` | CLI | Server URL; `--server` takes precedence |
| `CASSPEED_SERVER_TIMEOUT` | CLI | Request timeout; overrides `server.timeout` |
| `CASSPEED_OUTPUT_FORMAT`, `CASSPEED_OUTPUT_COLOR`, `CASSPEED_OUTPUT_EMOJI` | CLI | Output format, color, and emoji policy; explicit flags take precedence where available |
| `CASSPEED_DEBUG` | CLI | Boolean diagnostics override; `--debug` takes precedence, and an unset or empty value uses `debug` in `cli.yml` |

These are the complete application-specific environment variables read by the client. Other client preferences, including language, TUI, display mode, pager, cache, retries, and logging, come from `cli.yml` or command-line flags. The CLI reads standard `LC_ALL` and `LANG` values for locale detection.

`HOSTNAME` is a fallback input when resolving the server's public hostname. The service also reads platform-provided values such as `ProgramData`, `AppData`, and `LocalAppData` to select Windows paths. `container` and `KUBERNETES_SERVICE_HOST` identify application containers; `RC_SVCNAME` and `INVOCATION_ID` identify supervised service contexts. These values affect runtime detection only and are not application configuration keys.

`CASSPEED_DEBUG` accepts the same case-insensitive truthy and falsy words as server configuration. An invalid value emits a warning and uses `debug` from the selected `cli.yml`; `none` is not a boolean value.

## Overlay networks

Tor hidden service support starts an app-managed Tor process when a Tor binary is available. The service creates its own v3 onion address and publishes the hostname in health output. `server.tor` controls its binary path, public discovery, contact email, outbound networking, timeouts, circuits, bandwidth, and hidden-service settings. Inspect and change these values at `/server/{admin_path}/network/tor`; the authenticated API is `/api/{api_version}/server/{admin_path}/network/tor`.

I2P is opt-in outside containers and defaults on inside containers. Set `server.i2p.enabled`, `I2P_ENABLED`, or `--i2p` to control it. When enabled, the server prefers a dedicated `i2pd` process and falls back to the configured SAM bridge when no binary is available.

The I2P settings are `server.i2p.binary` (empty for auto-detection), `sam_address` (default `127.0.0.1:7656`), `virtual_port` (default `80`), `inbound_length` and `outbound_length` (default `3`, range `0–7`), `inbound_quantity` and `outbound_quantity` (default `5`, range `1–16`), `signature_type` (default `7`, accepted values `0` or `7`), and `bootstrap_timeout` (default `300` seconds, range `30–600`). `server.i2p.expose` defaults to false; set it true to include a healthy `.b32.i2p` address in `/api/autodiscover`. The admin page at `/server/{admin_path}/network/i2p` displays status and provides the configuration controls; the authenticated API mirror provides status, validation, restart, and address regeneration.

The initial `--config`, `--data`, `--cache`, `--log`, and `--backup` paths use OS-specific defaults. Settings are merged from `server.yml`, ordered files under `server.d/`, `server.d/cluster.yml` in Cluster Mode, `secrets.yml`, every-start variables, and flags. Init-only variables seed configuration on the first run and are ignored later. The generated secrets file is private and credential-bearing connection strings must not be copied into public configuration examples.

## Automated cluster joining

`CLUSTER_API_KEY` and `CLUSTER_API_SERVER` support unattended cluster setup. The key is a global, non-expiring Server Admin credential; generate a printable ASCII key of 64–512 characters and remove it as soon as automation no longer needs it. On first cluster initialization, the primary stores only its SHA-256 hash in shared cluster state. A joining node reads the key from its environment until it has joined and never persists it. Changing the environment after initialization does not rotate the stored key; use the Nodes administration page or `PUT`/`DELETE /api/{api_version}/server/{admin_path}/nodes/api-key` to set or remove it.

Set `CLUSTER_API_SERVER` on an unjoined node to the primary's HTTP(S) origin, without a path. HTTPS is required except for loopback, private, or single-label hosts on local networks. The server checks its identity, follows member nodes to the current primary, then uses the same version, hostname, and encrypted bootstrap checks as a one-use token join. Until a reachable primary is found, it retries with exponential backoff. The key grants full operator access and should be treated like `server.token`.

Cluster membership pruning uses shared setting `server.cluster.prune_after` (default `1h`). The primary's task runs every minute, removes nodes that have missed heartbeats beyond the threshold, and records the secrets those nodes held. Set it to `0` to disable pruning; supported units are `m`, `h`, and `d`, and bare numbers mean hours. Values below one minute are rejected and use the default. Short thresholds can remove nodes after only a brief network interruption; a pruned node must clear its stale cluster secrets and join again.

## YAML settings

This example shows the main settings. Omitted values use application defaults; consult `--help` and the generated configuration for the exact defaults of the running release.

```yaml
lang: en
output:
  color: auto
  # Optional: true or false. When omitted, follows NO_COLOR and TERM.
  # emoji: true
server:
  address: "[::]"
  port: ""
  fqdn: speed.example.org
  mode: production
  admin_path: administration
  api_version: v1
  maintenance:
    self_healing:
      retry_interval: 30s
      max_attempts: 0
    cleanup:
      disk_threshold: 90
      log_retention_days: 7
    notify:
      on_enter: true
      on_exit: true
  session:
    admin:
      cookie_name: admin_session
      max_age: 30d
      idle_timeout: 24h
    user:
      cookie_name: user_session
      max_age: 7d
      idle_timeout: 24h
    extend_on_activity: true
    secure: auto
    http_only: true
    same_site: strict
  users:
    enabled: true
    registration:
      mode: open
      require_email_verification: true
      allowed_domains: []
      blocked_domains: []
      invite_expiration: 7d
    roles:
      available: [admin, user]
      default: user
      permissions:
        admin: [read, write, delete]
        user: [read, own_profile, own_api_tokens]
    auth:
      require_2fa: false
      allow_2fa: true
      password_min_length: 8
      password_require_uppercase: false
      password_require_number: false
      password_require_special: false
  auth:
    oidc:
      enabled: false
      providers: []
    ldap:
      enabled: false
      providers: []
    saml:
      enabled: false
      providers: []
  database:
    driver: sqlite
  cache:
    type: memory
  notifications:
    backup_success: false
    backup_failure: true
    ssl_expiring: true
    ssl_expiring_days: 7
    ssl_renewal_failure: true
    security_alerts: true
    update_available: false
    webui:
      position: top-right
      duration: 3
      warning_duration: 5
    email:
      smtp:
        host: ""
        port: 587
        username: ""
        password: ""
        tls: auto
      from:
        name: CasSpeed
        email: no-reply@example.org
      events:
        startup: false
        shutdown: false
        backup_complete: false
        backup_failed: true
        ssl_expiring: true
        ssl_renewed: false
        ssl_renewal_failed: true
        login_alert: true
        security_alert: true
        scheduler_error: true
        password_changed: true
        token_regenerated: true
        update_available: false
        update_installed: true
        update_failed: true
        update_staged: true
        welcome: true
  trusted_proxies:
    additional: []
    client_ip_header: auto
  pages:
    contact:
      enabled: true
      captcha: simple
      success_message: Thank you for your message.
    help:
      content: ""
      mcp: ""
  security:
    reports:
      retention_days: 365
  privacy:
    data:
      sold: false
      stored_on_server: true
      sharing:
        - condition: analytics
          when: Tracking is configured and the visitor consents
          data: Anonymized usage information
        - condition: email
          when: SMTP is configured
          data: Email address and message content
    retention:
      period: Account data remains while the account is active.
      export_available: true
      deletion_available: true
    consent:
      show_until_acknowledged: true
      message: We use essential cookies and, with consent, preference and analytics cookies. We never sell data.
      message_if_sold: Data may be shared or sold as described in the privacy policy.
      policy:
        text: Privacy Policy
        url: /server/privacy
        version: "1"
      buttons:
        decline: Decline
        accept: I Agree
      position: bottom
      show_preferences: true
      preferences_text: Manage Preferences
    cookies:
      essential:
        enabled: true
        description: Required for authentication and site security.
      preferences:
        enabled: true
        description: Remembers theme, language, and interface preferences.
      analytics:
        enabled: true
        description: Helps us understand how visitors use the site.
        description_suffix_not_sold: Analytics data is anonymized and never sold.
        description_suffix_sold: Analytics data may be shared with third parties.
    third_party:
      services: []
  tracking:
    type: none
    id: ""
    url: ""
web:
  cors: "*"
  announcements:
    enabled: true
    messages: []
  llms:
    include_endpoints: true
    include_schemas: false
    custom_sections: []
test:
  max_concurrent: 3
  min_interval: 5
  default_duration: 10
  max_threads: 8
  results_retention: 30
  chunk_size: 1048576
  timeout: 60
```

`server.auth` configures external identity providers. The family-level `enabled` switch and each provider's `enabled` switch must both be true for its provider to be offered; all families and provider lists are disabled or empty in the example. Provider client secrets, LDAP bind passwords, and SAML private keys are stored encrypted in `secrets.yml`, not in the provider's `server.yml` entry. OIDC requires HTTPS plus PKCE, state, and nonce validation; browser and native API flows keep state and verifier data in short-lived server transactions. LDAP requires LDAPS or StartTLS; plaintext is limited to loopback testing. SAML uses the maintained `github.com/supatype/saml` fork selected for the Go advisory fix recorded in [the project IDEA.md](https://github.com/webappsgo/casspeed/blob/main/IDEA.md). Automatically generated SAML certificates rotate daily when they are within 30 days of expiry; the SP metadata endpoint then publishes the replacement certificate. Administrators must hand updated metadata or the new certificate to IdPs that pin the previous certificate. Provider management, OIDC/LDAP/SAML login, external-account username confirmation, and SAML single logout are implemented.

`server.session.admin` and `server.session.user` set the cookie name, absolute maximum age, and idle timeout for each session type. Durations accept Go duration units and day suffixes such as `30d`. `extend_on_activity` refreshes the idle expiry on requests; `secure` accepts `auto`, `true`, or `false`; `http_only` controls the HttpOnly cookie attribute; and `same_site` accepts `strict`, `lax`, or `none`. Defaults are 30 days for administrator max age, 7 days for user max age, and 24 hours for both idle timeouts.

Branding, SEO, and the default theme can be set in `server.yml` or any operator-managed drop-in. The server does not generate a branding-specific file. For example:

```yaml
server:
  branding:
    title: CasSpeed
    tagline: A privacy-respecting speed test
    description: A self-hosted, privacy-respecting internet speed testing service.
    content:
      about: ""
      privacy: ""
      terms: ""
      footer: ""
  seo:
    keywords: []
    author: ""
    og_image: ""
    twitter_handle: ""
web:
  ui:
    theme: dark
    accent: ""
```

Logo, favicon, and OpenGraph image values can be HTTPS URLs, inline `data:` URIs of at most 256 KiB decoded, or filenames in `{data_dir}/assets/`. Inline data URIs are returned unchanged; they are not converted to files. Multipart uploads use `logo_file`, `favicon_file`, and `og_image_file`, each limited to 256 KiB, and are stored in `{data_dir}/assets/`. Empty values use the embedded defaults. Configuration files are private (`0600`).

`web.ui.accent` accepts a six-digit `#RRGGBB` color. The server derives separate dark- and light-theme primary colors when needed to maintain at least 4.5:1 contrast, then serves them through `/static/css/runtime.css`. An empty or invalid value uses the built-in palette.

## TLS and Let's Encrypt

`server.ssl.enabled` enables HTTPS. `server.port` accepts one port or an HTTP/HTTPS pair such as `80,443`; a single port of `443` is HTTPS-only. The TLS listener is bound during startup and certificate-path settings require a restart. Certificates can be supplied with `cert` and `key`, or managed by the built-in Let's Encrypt client.

Let's Encrypt supports `http-01`, `tls-alpn-01`, and `dns-01`. HTTP-01 challenges are served by the HTTP listener and TLS-ALPN-01 by the HTTPS listener; the server does not open separate challenge ports. DNS-01 supports every DNS provider bundled with lego. Select the provider in `/server/{admin_path}/ssl`, then add values at `/server/{admin_path}/ssl/dns-credentials` or through `PATCH /api/{api_version}/server/{admin_path}/ssl/dns-credentials`. That write-only resource requires the current administrator password; omitted variables remain unchanged, `null` removes one API variable, and `clear: true` removes all values. The status API returns variable names and set state only. Common provider names are prefilled; other provider names can be entered as free-form credential rows. After submission, the SSL page shows lego's missing or invalid variable name as a warning and never displays a credential value. DNS credentials are stored as `enc:v1:` values in `secrets.yml`, removed from `server.yml` on startup, and never returned by the API or page. DNS provider construction is checked before issuance; successful issuance is the proof that DNS access works. Wildcard certificates require DNS-01.

`server.ssl.letsencrypt.domains` optionally selects the certificate subject and SAN list. It accepts at most 100 unique valid public host names; an empty list uses the resolved FQDN and every comma-separated `DOMAIN` value. The configured list is used for both first issuance and SAN-change reissuance. The SSL status API and page report the active certificate source and expiry, along with the UTC time and sanitized class of the most recent issuance/renewal attempt; the latter metadata is persisted in `server.db` and is not YAML configuration.

## Request limits

`server.limits` is stored in the configuration source that supplies it. Its defaults are a `10MB` request body cap, a CPU-scaled active-handler cap (`max(32, min(4096, logical CPUs × 64))`), a `30s` read timeout, a `30s` write timeout, and a `120s` idle timeout. Set `max_active_requests` to an integer from `1` through `65536` to override the CPU-scaled value. The server rejects requests above the active-handler cap with `503 Service Unavailable` and `Retry-After: 1`; it does not queue them. More restrictive endpoint-specific body limits still apply. Invalid limits use their documented defaults with a warning. All four settings apply after a valid configuration reload through graceful HTTP server replacement without downtime.

```yaml
server:
  limits:
    max_body_size: 10MB
    # Omit to use the CPU-scaled default.
    max_active_requests: 128
    read_timeout: 30s
    write_timeout: 30s
    idle_timeout: 120s
```

## Live configuration reload

While the server is running, it watches `server.yml`, `secrets.yml`, YAML files under `server.d/`, and files under `{data_dir}/assets/`. Changes are debounced and valid configuration is reloaded without restarting the process. Invalid YAML keeps that file's last valid contents; a configuration that fails validation keeps the active settings. The server applies hot-reloadable values, updates notification retention and SMTP delivery, and updates the Tor runtime when its settings change. Changes to listener ports or addresses, TLS listener settings, database settings, daemonization, PID file, admin path, or API version are retained for the next start; `server.daemonize: true` detaches manual starts, while service-managed and container starts remain in the foreground; the server logs which settings require a restart, and admin pages show the restart notice. SMTP configuration is rebuilt after a valid reload. TLS certificate files are read from disk during each handshake, including renewed managed certificates, and branding assets are served from disk on each request. Replacing either file takes effect without restarting the process. HTTP read, write, and idle timeout changes gracefully replace the active HTTP server generation while preserving the bound listener.

## Maintenance mode

`server.maintenance.self_healing.retry_interval` controls the interval between database and required filesystem health retries (default `30s`). Health checks committed write probes for the user, server, and scheduler databases and checks the configured config, data, and log directories with private temporary write probes. Critical direct database write failures also enter maintenance. `max_attempts: 0` retries without a limit; a positive value stops retries after that many failures. Invalid retry values use the defaults. A database startup failure still starts a restricted listener with health and maintenance guidance. When a database write probe fails, required filesystem access fails, or the data volume is full, health changes to `maintenance`; non-read HTTP requests receive `503 Service Unavailable` with `Retry-After`, `X-Maintenance-Mode`, and `X-Maintenance-Reason` headers. Reads continue only when the database or configured cache can serve them; health and the restricted maintenance page remain available without either. Recovery verifies committed database writes and required filesystem access before writes are re-enabled. Maintenance alerts use administrator notification preferences and fall back to the configured admin contact email when notification storage is unavailable. When disk usage reaches the configured `disk_threshold` (default 90%), cleanup runs at most once per hour: it removes rotated logs older than `log_retention_days`, regular files older than 24 hours under the service-owned `data/tmp` directory, and backups beyond the configured backup retention policy. Active logs and symlinks are preserved. The maintenance page at `/server/{admin_path}/maintenance` shows only health diagnostics and recovery guidance without authentication only while the application database is unavailable; otherwise it requires the normal administrator session. The page is read-only: recovery proceeds through self-healing or the CLI, not a dashboard toggle.

`server.restore` limits are stored in the configuration source that supplies them. `max_archive_size` defaults to `20GB`, `max_expanded_size` to `50GB`, `max_files` to `1000000`, and `max_path_length` to `4096` bytes. Size values accept a positive byte count or a `KB`, `MB`, `GB`, or `TB` suffix. Zero, negative, malformed, or overflowing values are replaced with defaults and logged. CLI and server backup verification and restore use these limits.

## Scheduler

The built-in scheduler starts with the server and stores task state and run history in `server.db`. `server.scheduler.timezone` selects an IANA timezone (default `America/New_York`), and `server.scheduler.catch_up_window` sets how late a persisted run may be and still run after startup (default `1h`). Each entry under `server.scheduler.tasks` can set `schedule`, `enabled`, `retry_on_fail`, `retry_delay`, and `timeout`. Schedules accept five-field cron expressions and aliases such as `@hourly`, `@daily`, `@weekly`, and `@monthly`, plus `@every` intervals of at least ten seconds. The admin Scheduler page shows registered jobs and run history.

The daily `ssl_renewal` task also checks all configured and discovered certificates. It emits one notification per certificate fingerprint at each 30-, 14-, 7-, 3-, and 1-day rung, and prunes reminder state for certificates no longer discovered. Only the urgent 7-, 3-, and 1-day rungs can send email, controlled by `server.notifications.ssl_expiring`, `server.notifications.ssl_expiring_days`, and each administrator's notification preferences. Failed email sends are reported and are not queued or retried. The dashboard displays the urgent banner to administrators with the WebUI event enabled.

The current built-in task IDs include `session_cleanup`, `token_cleanup`, `privacy_request_worker`, `breach_notification_worker`, `webhook_delivery_worker`, `privacy_request_cleanup`, `public_ip_refresh`, `log_rotation`, `ip_block_cleanup`, `security_cleanup`, `keyserver_retry`, `update_check`, `backup_daily`, `backup_hourly`, `blocklist_update`, `geoip_update`, `cve_update`, `ssl_renewal`, `health_probe`, `healthcheck_self`, and `saml_certificate_rotation`. Daily full backups run at 02:00. Hourly incremental backups are disabled by default and run at the top of each hour when enabled. In system mode, an unwritable configured backup directory is reported once during startup and the same diagnostic is attached to later daily/hourly backup failures; the configured directory is never silently changed. Health probe results refresh every 30 seconds; `healthcheck_self` reports the cached health state every five minutes. `tor_health` is registered when Tor is available, and `i2p_health` only when I2P is enabled. Privacy, breach, and webhook delivery workers run every minute; cleanup runs daily at 03:45. Task activity is written to the server log. On a shared database, global tasks use one cluster lease, while local tasks such as backups use node-specific scheduler rows. Cluster heartbeat and the internal `cluster_update_rollout` task are registered only with a shared cluster database; the rollout poller hands one node at a time the desired release and waits for a healthy heartbeat at that version before assigning the next node.

The `breach_notification_worker` retries transient failures up to three times with exponential delay, starting at five minutes. Terminal delivery outcomes remain persisted; aggregate-count and audit reconciliation retries do not resend completed notifications.

## Blocklist sources

`server.security.blocklists` controls filtering and feed updates. `enabled` and `auto_update` default to true; `action` is `reject` (403) or `drop`, and `reject_message` is optional and limited to 512 UTF-8 bytes. The built-in `firehol_level1` IP source is always active. Add operator-managed feeds under `extra_sources` with a unique lowercase `id`, required `type` (`ip` or `domain`), HTTPS `url`, optional `format` (`auto`, `plain`, `cidr`, or `hosts`; default `auto`), and optional `enabled` (default true). `cidr` and `hosts` require `type: ip`. Source updates retain the previous good copy if a download or validation fails. Attempts are limited to one per source per hour; a forced update bypasses only that interval. A source becomes degraded after 72 hours without a successful update, and a source that has never loaded is also degraded. See the blocklist API and administration pages for management details.

`server.update.branch` defaults to `stable`; `--update branch <stable|beta|devel>` persists a selected channel in the file that currently supplies it, and `daily`, `rolling`, `dev`, and `development` are normalized to `devel`. Channels are cumulative: beta also considers stable releases, and devel also considers beta and stable releases. `server.update.auto_install` defaults to `false`, and `server.update.defer_days` accepts `0` through `365` (default `0`). The `update_check` task defaults to 06:00 daily, applies the configured channel and scheduled defer window, and persists successful checks. Manual checks use the configured channel and ignore the defer window. When `auto_install` is enabled, an elevated Unix server stages an eligible release under its data directory and exits with status `75` for its supervisor to restart it; OpenRC and SysV stage it for the next manual restart. A server that did not start elevated and Windows services only notify administrators. Startup independently verifies the staged binary against the official HTTPS checksum, preserves the previous executable until the new server passes local health readiness, and rolls back an unhealthy candidate on the next elevated start. In shared-database clusters, update_check publishes a durable desired version and the local rollout task hands the target node through shared cluster state. It updates one node at a time and advances only after that node's healthy heartbeat reports the desired version; the Updates page and GET settings API expose current rollout state. Rollback stops advancement for review. If no remaining node is healthy because it is offline or degraded, the rollout stays pending and reports that it is waiting; nodes without automatic-install privilege remain pending for manual operator action.

The scheduled checker persists the successful release result independently from its notification delivery marker. If the administrator update notification fails, the next scheduler attempt retries it; after successful delivery the same version is not announced again. A shared-cluster rollout also records failed and rolled-back targets and pauses before assigning another node.

## GeoIP rules

GeoIP is always active; there is no enable switch. ASN (`origin-asn.mmdb`), Country (`user-country.mmdb`), City IPv4 (`dbip-city-ipv4.mmdb`), and City IPv6 (`dbip-city-ipv6.mmdb`) are downloaded and validated independently into `{data_dir}/security/geoip/`. Each has its own `{database}.last_updated` marker and health check; a failed update preserves that database's previous file and marker, and lookup fails open when data is missing, stale, or unavailable. The admin page shows the scheduler task schedule and each database's MMDB type, build time, size, last update, and health. `server.geoip.deny_countries` blocks listed ISO 3166-1 alpha-2 codes; a non-empty `allow_countries` allows only those codes and takes precedence. `unknown_behavior` and `tor_behavior` accept `allow` or `block`, both defaulting to `allow`. The allowlist in `server.security` bypasses country blocking.

`content_restrictions` maps a country code, `UNKNOWN`, or `TOR` to stable public content IDs. CasSpeed shared test results use `speedtest:{id}` with the immutable result primary key; these rules cover the HTML share page, its JSON API, and PNG/SVG images. `presets` maps names matching `[a-z0-9_-]{1,64}` to up to 250 country codes for reuse; presets are not bundled and are never applied automatically. The GeoIP admin form accepts one `name: CODE,CODE` preset per line. Its optional `preset_name` and `preset_source` fields save the submitted `deny_countries` or `allow_countries` selection with the same request; loading a preset only pre-fills the form for review. Database refresh timing is controlled by the `geoip_update` scheduler task.

## Logging

Logging settings live in `server.logs` in the configuration source that supplies them. The
defaults apply to every log kind unless a kind overrides them. Rotation accepts
`never`, `daily`, `weekly`, `monthly`, `yearly`, a size such as `50MB`, or a
time-and-size pair such as `weekly,50MB`. Retention accepts `none`, an archive
count, a duration such as `14d` or `4w`, or `forever`. The server applies each
kind's configured rotation and retention policy when opening its local log
file. `server.logs.audit.compress` writes rotated audit archives as `.gz`;
`keep` is applied to compressed archives without breaking the audit hash
anchor. In system mode, an existing `server.logs.audit.group` grants that
group read access through mode `0640` on audit files and `2750` on the log
directory. The group is ignored in user mode. Access logs support Apache
combined, Nginx common, JSON, and custom formats; server and error logs support
text and JSON. The global level applies
to server and security loggers. `audit` remains JSON Lines and has its own
rotation defaults. Enabled Loki and remote syslog sinks deliver asynchronously
through bounded queues; credentials and configured secret values are redacted
before delivery. Remote delivery is disabled by default, local log files remain
canonical, and a full queue drops the newest event while counting the drop.
Remote debug forwarding is disabled because the current schema has no debug
opt-in. TLS syslog certificate files resolve under `{config_dir}/ssl/` and
client private keys must be mode `0600`.

## Configuration sections

Configuration is merged from built-in defaults, `server.yml`, `server.d/*.yml` in filename order, `server.d/cluster.yml` in Cluster Mode, and then `secrets.yml`. Operators choose how to organize drop-ins; credentials belong in `secrets.yml`. The main key groups are:

| Keys | Purpose |
|---|---|
| `server.address`, `server.port`, `server.fqdn`, `server.api_version`, `server.baseurl`, `server.mode`, `server.pidfile`, `server.daemonize` | This node's listener and runtime identity |
| `server.database`, `server.cache`, `server.ssl`, `server.trusted_proxies`, `server.cluster` | Database driver/URL/replicas, cache backend and connection, TLS/Let's Encrypt, proxy trust, and node-cluster settings |
| `server.branding`, `server.seo`, `web.ui.theme`, `web.ui.accent` | Site title, content, metadata, and theme; set these in `server.yml` or an operator-managed drop-in |
| `web.*`, `server.cors`, `server.csrf`, `server.url_detection`, `server.compression`, `server.healthz`, `server.i18n` | Web behavior, browser security, URL handling, health aliases, and languages |
| `server.pages`, `server.contact` | Public page content, contact form fields, CAPTCHA, and abuse controls |
| `server.privacy`, `server.compliance`, `server.tracking` | Privacy disclosures, consent, compliance, and consent-gated analytics |
| `server.security`, `server.rate_limit`, `server.geoip`, `server.limits`, `server.tokens`, `data.*` | Security controls, abuse limits, GeoIP, and token policy |
| `server.logs`, `server.metrics`, `server.notifications` | Logging, telemetry, and notification delivery |
| `server.tor`, `server.i2p` | Optional overlay network listeners and service settings |
| `server.maintenance`, `server.scheduler`, `server.update`, `server.auto_update`, `server.backup`, `server.restore`, `cli` | Scheduled work, maintenance, updates, backups, restore, and CLI defaults |
| `server.auth`, `server.users`, `server.orgs`, `server.session`, `server.admin`, `server.admin_path` | Authentication, regular users, sessions, and administration |
| `test.*` | Speed-test duration, concurrency, data chunk size, and retention |

CLI binary downloads use `cli.binary_download.dir` and `cli.binary_download.require_auth` in the configuration source that supplies them. The directory contains operator-provisioned release binaries plus `version.txt` and `sha256.txt`; the server verifies each checksum before listing or serving a binary. Downloads use `/api/{api_version}/cli/binaries/{filename}`.

The server writes node-specific values to `server.yml`, area settings such as branding to `server.d/`, and credentials to `secrets.yml`. Environment variables for database and cache connection URLs seed configuration on first run; later starts use the saved values. Do not put credentials into `server.yml` when the application can keep them in `secrets.yml`.

User configuration belongs under `server.users`. Registration mode is `open` or `private`; private mode blocks public self-registration while preserving administrator invitation and direct-creation flows. Allowed and blocked email-domain lists are checked during registration. `roles.available` is the allowlist for account and invite roles; `roles.default` applies to new self-registrations. The permissions map associates configured role names with their regular-user permissions and never grants Server Admin access. The `auth` section controls password complexity and whether users may enable two-factor authentication. If verification is required but SMTP is not configured, the app treats addresses as verified and does not send email.

External identity settings live in `server.auth.oidc`, `server.auth.ldap`, and `server.auth.saml`. A family-level `enabled` flag and each provider's `enabled` flag must both be true before its sign-in option is offered. OIDC providers define issuer/discovery URL, client ID and scopes, claim mapping, username resolution, group-to-role mapping, PKCE/state/nonce requirements, clock skew, and token/session behavior. LDAP providers define a TLS-protected server URL, bind and search DNs, user/group filters, attribute mapping, connection timeouts, pool limits, failover servers, and nested-group behavior. SAML providers define IdP metadata, SP entity ID and ACS URL, attribute/role mapping, NameID format, signing/logout behavior, and certificate settings. The `client_secret`, `bind_password`, and `sp_private_key_pem` values are encrypted in `secrets.yml`; never place them in `server.yml`. See [Integrations](integrations.md) for provider setup and login behavior.

`server.database.driver` accepts `sqlite` (`sqlite2` and `sqlite3` aliases), `libsql` (`turso`), `postgres` (`pgsql` and `postgresql`), `mysql` (`mariadb`), and `mssql` (`sqlserver`). Remote stores use the configured database URL or individual connection fields and apply driver-specific schema migrations. The application and scheduler share the remote database. PostgreSQL, MySQL/MariaDB, and MSSQL are the database choices for cluster mode; libSQL is a remote-only standalone connection. `DATABASE_URL` or the separate `DB_*` variables seed configuration on first run only. MongoDB is not a primary database and is configured only in a project-specific `mongodb:` block.

Cache type can be `none`, `memory`, `valkey`, or `redis`. The `valkey://` and `redis://` schemes use plaintext transport; `valkeys://` and `rediss://` enable TLS. `unix://` connects to a local Valkey or Redis socket and cannot be used for cluster cache. Cache connection options include a URL or separate server address, port, database number, user/password, TLS and certificate settings, pool sizing, connection timeouts, key prefix, and expiry. `CACHE_URL` seeds the connection on first run and is ignored afterward. A URL containing a password or token is stored in `secrets.yml`; it is redacted in the admin interface and never returned by an API.

The documented URL forms are accepted by the database and cache configuration. A saved URL takes precedence over separate connection fields. `DATABASE_URL`, `DB_*`, `CACHE_URL`, and `CACHE_*` are read only during first-run configuration; later changes must be made in the saved configuration.

| Database driver | URL form | Example |
|---|---|---|
| SQLite | Path or `file:` | `{data_dir}/db/users.db` for application data; `{data_dir}/db/server.db` for server state |
| libSQL | `libsql://`, `https://`, private-only `http://` | `libsql://{database}.turso.io?authToken={token}` or `https://{host}` with `server.database.token` |
| PostgreSQL | `postgres://`, `postgresql://` or separate fields | `postgresql://{user}:{password}@{host}:5432/{database}?sslmode=require` |
| MySQL | `mysql://`, `mariadb://` | `mariadb://{user}:{password}@{host}:3306/{database}` |
| Microsoft SQL Server | `sqlserver://`, `mssql://` | `sqlserver://{user}:{password}@{host}:1433?database={database}&encrypt=true` |
| Valkey cache | `valkey://`, `valkeys://` | `valkey://:{password}@{host}:6379/0` |
| Redis cache | `redis://`, `rediss://` | `rediss://{user}:{password}@{host}:6379/0` |
| Valkey or Redis over a local Unix socket | `unix://` | `unix:///run/valkey/valkey.sock?db=0` or `unix://:{password}@/run/valkey/valkey.sock` |

A rejected database URL is never replaced with SQLite or another configured database. The server reports `server.database.url` with guidance to use the URL form, without logging the value, then starts in read-only maintenance mode and retries the saved URL. Correcting `server.database.url` in the saved configuration is picked up by the configuration watcher without a restart.

For remote database or cache URLs, choose a TLS mode explicitly. `sslmode=verify-full` verifies a database certificate chain and hostname; `tls_skip_verify: false` enables cache verification. Credentials in connection URLs are secrets: use deployment secret injection for first-run variables, keep the saved secret file private, and never add a real URL to a public example.

SMTP settings may be supplied in `server.notifications.email.smtp` and `server.notifications.email.from`, or through `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TLS`, `SMTP_FROM_NAME`, and `SMTP_FROM_EMAIL`. The service checks the SMTP greeting and EHLO exchange at startup and after an email configuration change; email is available only after that probe succeeds. With no available SMTP transport, notification records remain available in the application but email delivery is skipped. `server.notifications.email.events` defines the server-wide email defaults. Administrators can edit those switches at `/server/{admin_path}/notifications`, and the policy API at `GET/PATCH /api/{api_version}/server/{admin_path}/notifications` returns and accepts the `email_events` map without exposing SMTP credentials. Email defaults are disabled for startup, shutdown, backup completion, successful SSL renewal, and update availability; they are enabled for backup failure, SSL expiry or renewal failure, login and security alerts, scheduler errors, password or two-factor changes, token regeneration, recovery-key events, update installation/failure/staging, and welcome mail. User security notifications go to the verified account email. Other user notification emails go to the verified notification email when configured, falling back to the verified account email. A user preference overrides its server-wide event default; required security events remain enabled. Per-event WebUI and email preferences are independent; administrator-managed templates are rendered for events that support email.

Outbound webhook endpoints are configured under `server.contact.{admin,security,abuse,general}.webhooks` in the configuration source that supplies them. Startup moves endpoint URLs and generated 32-byte signing keys into mode-`0600` `secrets.yml`; each transport uses a sibling `{transport}_secret` value. Supported transports are Telegram, Discord, Slack, Mattermost, Pushover, Gotify, and generic HTTPS JSON. Webhook deliveries persist in `server.db`, use UUIDv7 idempotency IDs, and retry transient HTTP/network failures with the configured specification schedule. Failed email sends remain unqueued and are not retried.

Other `server` settings include contact recipients and webhooks, DPO details, contact-form CAPTCHA and abuse controls, SSL certificates and Let's Encrypt, scheduler tasks and timezone, and rate limits. Branding and SEO settings live in the merged configuration. A security PGP public key is served at `/.well-known/pgp-key.asc` while a keypair exists. Do not put secrets in public documentation or expose them through public configuration APIs.

The `/server/privacy` page and `/api/{api_version}/server/privacy` response use `server.privacy` to show sale status, sharing, cookie descriptions, retention, and third-party services. The CCPA controls appear only when `server.privacy.data.sold` is true. Administrators can edit these settings at `/server/{admin_path}/privacy`; the authenticated API mirror is `/api/{api_version}/server/{admin_path}/pages/privacy` (`GET` and `PATCH`). Operators may extend the built-in policy with `server.branding.content.privacy`; the built-in collection, usage, and security sections remain application content.

`server.api_version` selects `v1` or `v2` for the canonical REST prefix; the default is `v1`. The compatibility alias `/api` remains available for explicitly documented unversioned endpoints.

The generated AI discovery document is available at `/.well-known/llms.txt` and `/llms.txt`. `web.llms.include_endpoints` controls the endpoint list, `include_schemas` adds request and response schema details, and `custom_sections` appends up to ten Markdown sections. A custom section title is limited to 80 characters and its content to 4096 characters; HTML is escaped and links are limited to HTTPS or relative paths.

`server.tracking` supports `none`, `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, and `cloudflare`. Provider-specific ID and URL validation is applied at startup and when saved from `/server/{admin_path}/tracking` or its authenticated API mirror `/api/{api_version}/server/{admin_path}/tracking`. Analytics markup and provider hosts are added only after analytics consent. The same-origin `/server/tracking.js` endpoint returns 404 unless the provider is configured and the visitor has opted in; tracking is suppressed on `.onion` and `.i2p` requests.

## Secrets and operations

The service creates `{config_dir}/secrets.yml` with restrictive permissions. It stores generated credentials, encryption material, and any credential-bearing cache URL. The operator token uses the `adm_` prefix and is printed once when first generated; save it securely. The first administrator setup flow separately issues a one-time administrator API token. Never commit either secret or include it in logs or documentation.

Only trust reverse proxies that you operate. Add their IP addresses or CIDR ranges under `server.trusted_proxies.additional`; untrusted peers cannot choose the client address through forwarding headers. Use HTTPS on untrusted networks and protect configuration, data, backup, and log directories.

### Shared database outage fallback

When the configured database cannot be opened, the server serves the last-synced `server.d/cluster.yml` and `{data_dir}/assets/` content in degraded read-only mode. The fallback allows the home page, config-backed informational pages and their public read-only APIs, embedded static files, branding assets, health endpoints, and the maintenance dashboard. User, admin, speed-test, and other database-backed routes report `503`; every unsafe HTTP method is rejected. Authentication headers and stale user-session cookies are ignored in this mode. Local edits to shared keys are restored from the startup snapshot and never applied. The recovery monitor reconnects using the configured retry interval, reconciles the database-authoritative cluster file and assets, validates the result, and requests one controlled normal-startup restart. Unix replaces the process directly; Windows releases listeners before starting the replacement. A Windows launch failure exits with a distinct database-recovery restart status for its service supervisor.

Shared-setting writes from server admin, API, and setup handlers call `config.Save`, whose installed runtime hook updates `srv_config` with row-revision CAS before writing node files. branding asset uploads persist their `assets.{name}` row before the local file and tombstone the row if installation rolls back. `server.yml`, `secrets.yml`, setup-token files, generated keys/certificates, operator `.well-known` files, and custom `{config_dir}/template/email/` overrides are separate file-backed paths outside the generated cluster configuration plus `{data_dir}/assets/` sync set. Client CLI configuration files are client-local; server setting changes made by the CLI use the server API.

While the database is down, the five-second fallback poll compares parsed area-file and asset values with the startup snapshot. A parse failure or any changed value triggers one atomic snapshot rewrite; this includes malformed YAML that cannot reach the normal watcher callback. A successful repair is silent and does not become a repeating degraded-warning event.
