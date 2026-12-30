# Configuration

CasSpeed reads configuration files from its configuration directory and applies built-in defaults. Keep the files private, never commit runtime configuration, and do not copy secrets into support requests.

## Files

The configuration directory is selected by `--config`, then `CONFIG_DIR`, then the operating-system default. The usual defaults are `/etc/casapps/casspeed/` for a privileged Linux service, `~/.config/casapps/casspeed/` for a regular Linux user, `/Library/Application Support/casapps/casspeed/` or `~/Library/Application Support/casapps/casspeed/` on macOS, `%ProgramData%\casapps\casspeed\` or `%AppData%\casapps\casspeed\` on Windows, and `/config/casspeed/` in a container. Explicit path flags and environment variables may select another directory.

| File | Purpose |
|---|---|
| `{config_dir}/server.yml` | Base configuration; created on first run |
| `{config_dir}/server.d/*.yml` and `*.yaml` | Optional overrides; filenames are applied in byte-wise order |
| `{config_dir}/secrets.yml` | Credentials and generated secret values; one file |

On BSD, the default config directory is `/usr/local/etc/casapps/casspeed/`. On macOS, Windows, and Linux, the defaults are shown in the paragraph above; containers use `/config/casspeed/`.

Only regular `*.yml`/`*.yaml` drop-ins are loaded. Hidden files, backup suffixes, other extensions, and subdirectories are ignored. The generated `server.d/cluster.yml` is applied after hand-written drop-ins. Maps merge recursively; scalar and list values replace the lower layer, except OIDC, LDAP, and SAML provider lists, which merge by provider `name`. Configuration files use mode `0600`; `server.d/` uses `0700`. A safe read-only file may be used with a warning. A symlinked drop-in is read-only, and edits to a key supplied by it are refused.

## Precedence

The effective order, lowest to highest, is:

1. Built-in defaults
2. `server.yml`
3. `server.d/` drop-ins in byte-wise filename order
4. Generated `server.d/cluster.yml` in Cluster Mode
5. `secrets.yml`
6. Every-start environment variables
7. Command-line flags

For example, `server.port` set to `8080` in `server.yml`, `8443` in `server.d/20-listener.yml`, and `9000` in `PORT` resolves to `9000`; `--port 9443` overrides all of them. A cluster-shared setting in the generated cluster file overrides the same key in local files.

## Missing, empty and invalid values

A missing or `null` value does not override a lower layer. An empty string, list, or map also acts as unset unless that setting explicitly assigns a meaning to empty. For CasSpeed, `server.port: ""` requests a random port in the 64xxx range, while `web.cors: ""` disables CORS. Empty `server.branding.content.footer` produces no custom footer block. Invalid values fall through to the next lower layer and produce one warning naming the source file, YAML line, and dotted key; the configured value is never included. Unknown keys are ignored with one source-aware warning. A malformed file is skipped at startup; during reload, the last known-good copy remains active. When `secrets.yml` becomes parseable again, the server hot-loads its present credentials without generating a replacement merely because a stable token or encryption key is omitted. Invalid members of a list or map are omitted or defaulted while valid siblings remain active. A malformed non-empty `server.token` is preserved, operator authentication fails closed, and health reports `degraded` with `server_token_invalid`; the process continues. An unparseable `secrets.yml` is never rewritten or used to generate credentials; startup continues with its credentials unavailable and health reports `secrets_unreadable`. Unusable `server.yml`/`secrets.yml` permissions remain startup errors.

## Where changes are saved

The admin panel, CLI, setup flow, and API update the file that currently supplies a setting. If only the built-in default supplies it, the value is written to `server.yml`; credentials are written to `secrets.yml`. The update preserves unrelated keys, ordering, and comments. It refuses writes to environment- or flag-sourced settings, read-only files, and symlinked drop-ins. The server does not move settings between files; the one exception is a credential found outside `secrets.yml`, which is moved there after a byte-for-byte `.bak` copy. A legacy key is renamed in the file where it occurs, also with a `.bak` copy.

## Environment variables

Init-only variables seed settings on first run and are ignored after the saved value exists. The exception is automated cluster joining: `CLUSTER_API_KEY` and `CLUSTER_API_SERVER` are read at each start until the node successfully joins, then ignored.

### Every-start variables

| Variables | Effect |
|---|---|
| `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`, `BACKUP_DIR`, `DATABASE_DIR`, `PID_FILE` | Select configuration, data, cache, log, backup, SQLite database, or PID paths; matching path flags take precedence |
| `PORT`, `LISTEN`, `DOMAIN`, `MODE`, `DEBUG`, `TZ` | Select listener, public hostnames, run mode, diagnostics, or process timezone |
| `NO_COLOR`, `TERM` | Apply terminal output policy; `NO_COLOR` disables color and emoji, and `TERM=dumb` disables color |

### Init-only variables

| Variables | Seeded settings |
|---|---|
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | `server.branding.title`, `server.branding.tagline` |
| `DATABASE_URL` | `server.database.url` |
| `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | Separate `server.database` connection settings when `DATABASE_URL` is unset; credentials go to `secrets.yml`. `DATABASE_DRIVER` is a deprecated alias for `DB_TYPE` |
| `CACHE_URL` | `server.cache.url` |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Separate `server.cache` connection settings when `CACHE_URL` is unset; credentials go to `secrets.yml` |
| `I2P_ENABLED` | Initial `server.i2p.enabled` value |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_PASSWORD`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Initial mail transport and sender settings; the password goes to `secrets.yml` |
| `CLUSTER_API_KEY`, `CLUSTER_API_SERVER` | Automated join credentials and primary URL until a node joins; automation only, and `CLUSTER_API_KEY` is not recommended |

Command-scoped variables are not server configuration: `CASSPEED_BACKUP_PASSWORD` and `CASSPEED_BACKUP_PASSWORD_NEW` apply only to restore commands; `CASSPEED_TOKEN`, `CASSPEED_SERVER_PRIMARY`, `CASSPEED_SERVER_TIMEOUT`, `CASSPEED_OUTPUT_FORMAT`, `CASSPEED_OUTPUT_COLOR`, `CASSPEED_OUTPUT_EMOJI`, and `CASSPEED_DEBUG` apply to the CLI; `LC_ALL`/`LANG` select CLI language and `SHELL` selects completion output. `CASSPEED_UPDATE_ATTEMPT` is an internal updater marker, not an operator setting.

## Cluster Mode

In Cluster Mode, shared configuration is stored in the remote database and each node writes the database state to its generated `server.d/cluster.yml`. Node-local keys are `server.port`, `server.address`, `server.fqdn`, `server.mode`, `server.api_version`, `server.baseurl`, `server.pidfile`, `server.daemonize`, `server.debug.*`, `server.database.*`, `server.cache.*`, `server.ssl.*`, and `server.trusted_proxies.*`. All other keys, including CasSpeed-defined sections and `server.cluster.prune_after`, are shared. Credentials are synchronized separately in encrypted form; they are not rows in the configuration table.

The shared database stores credentials in `srv_secrets` as AES-256-GCM ciphertext (`enc:v1:`) under the cluster encryption key. Each node checks the shared secret version every five seconds and atomically updates its own mode-`0600` `secrets.yml`, preserving comments. The encryption key itself stays node-local and is delivered to joining nodes through the authenticated join payload. A local edit to `secrets.yml` is submitted with a per-key version check; when two nodes change the same key, the higher-version value wins and the conflict is logged. Secret-change audit events contain the key name and node ID, never the credential value.

The database is authoritative after the initial seed. A local copy of a shared key in `server.yml` or a hand-written drop-in is shadowed by `cluster.yml`; editing that copy has no effect. Change shared settings through the admin panel, CLI, or API. A hand-edited `cluster.yml` is overwritten at the next sync. If the database is unavailable, the node uses its last generated file in read-only degraded mode and refuses shared-setting writes.

## Upgrading

On upgrade, the legacy `yaml.d/` directory is renamed to `server.d/` once. Recognized legacy keys are renamed in place in the file that contains them, after creating a byte-for-byte `.bak` copy. A canonical destination already present takes precedence; lower-priority legacy source keys remain untouched when a higher-priority file defines that destination. Unknown legacy keys are warned about and retained. Credentials found in other config files are moved to `secrets.yml` after a backup; DNS credentials remain encrypted there.

## Reference

This reference contains all 520 YAML-tagged configuration fields, including provider entry fields. Defaults are from `config.Default()` and the AI.md runtime rules; credentials are redacted. A blank or `null` value can inherit from a lower-precedence source as described above. Restart means the change applies only after a server restart.

CasSpeed has no arbitrary `.well-known` settings or per-entry enable switches. It generates the protocol entries documented in [Integrations](integrations.md#public-api-and-discovery) and [Security](security.md#public-security-endpoints); their source and status are shown on the administrator Web settings page. The security.txt inputs are `web.security.report_url`, the optional `server.contact.security.email` mailto address, and the RFC 3339 `expires` value saved through the Web settings API. An operator file under `{data_dir}/web/.well-known/` overrides a generated entry. The public health aliases are `server.healthz.root.enabled` (maps `/healthz` directly to `/server/healthz`) and the versioned API health route under `/api/{api_version}/server/healthz`.

### `cli`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `cli.binary_download.dir` | `string` | `""` | No | Directory into which the CLI downloads its binary. |
| `cli.binary_download.require_auth` | `bool` | `false` | No | Authentication is required before the CLI binary can be downloaded. |

### `data`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `data.cve.source` | `string` | `"https://nvd.nist.gov/feeds/json/cve/2.0"` | No | Base URL for the NVD JSON 2.0 data feeds. |
| `data.trivy.enabled` | `bool` | `false` | No | Whether the Trivy vulnerability database is enabled. |
| `data.trivy.source` | `string` | `"ghcr.io/aquasecurity/trivy-db:2"` | No | Container image reference for the Trivy vulnerability database. |

### `lang`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `lang` | `string` | `""` | No | Default language used for server-rendered pages and translated messages. |

### `output`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `output.color` | `string` | `"auto"` | No | Color-output policy for terminal color output. |
| `output.emoji` | `*bool` | `null` | No | Whether CLI output includes emoji characters. |

### `server.address`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.address` | `string` | `"[::]"` | Yes | Address on which the HTTP listener binds. |

### `server.admin`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.admin.email` | `string` | `"admin@9bcbefb03c6a"` | No | Administrator email address used for operator contact and critical notices. |

### `server.admin_path`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.admin_path` | `string` | `"administration"` | No | URL path segment for the server administration panel. |

### `server.api_version`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.api_version` | `string` | `"v1"` | No | Version prefix used for the canonical REST API routes. |

### `server.auth`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.auth.ldap.enabled` | `bool` | `false` | No | Whether LDAP sign-in is enabled. |
| `server.auth.ldap.providers` | `[]config.LDAPProviderConfig` | `null` | No | LDAP identity-provider entries; a family and provider must both be enabled. |
| `server.auth.ldap.providers[].admin_groups` | `[]string` | `null` | No | External identity groups whose members receive administrator access through this LDAP directory provider. |
| `server.auth.ldap.providers[].attributes` | `map[string]string` | `null` | No | LDAP attributes read by this LDAP directory provider for account details and group membership. |
| `server.auth.ldap.providers[].auto_register` | `bool` | `false` | No | Whether this LDAP directory provider creates a local account after a successful first sign-in. |
| `server.auth.ldap.providers[].base_dn` | `string` | `""` | No | Base distinguished name searched by this LDAP directory provider. |
| `server.auth.ldap.providers[].bind_dn` | `string` | `""` | No | Service-account distinguished name used by this LDAP directory provider for LDAP searches. |
| `server.auth.ldap.providers[].bind_failure_backoff` | `string` | `""` | No | Delay after a failed LDAP bind by this LDAP directory provider. |
| `server.auth.ldap.providers[].connect_timeout` | `string` | `""` | No | Maximum time allowed to establish a connection for this LDAP directory provider. |
| `server.auth.ldap.providers[].display_name` | `string` | `""` | No | Human-readable name displayed for this LDAP directory provider. |
| `server.auth.ldap.providers[].enabled` | `bool` | `false` | No | Whether this LDAP directory provider is enabled. |
| `server.auth.ldap.providers[].failover_servers` | `[]string` | `null` | No | Alternate LDAP endpoints tried by this LDAP directory provider when its primary is unavailable. |
| `server.auth.ldap.providers[].follow_referrals` | `bool` | `false` | No | Whether this LDAP directory provider follows LDAP referrals. |
| `server.auth.ldap.providers[].group_base_dn` | `string` | `""` | No | Base distinguished name searched for groups by this LDAP directory provider. |
| `server.auth.ldap.providers[].group_filter` | `string` | `""` | No | LDAP filter used by this LDAP directory provider to find group memberships. |
| `server.auth.ldap.providers[].name` | `string` | `""` | No | Name displayed for this LDAP directory provider. |
| `server.auth.ldap.providers[].nested_groups` | `bool` | `false` | No | Whether this LDAP directory provider resolves nested LDAP group memberships. |
| `server.auth.ldap.providers[].page_size` | `int` | `0` | No | Maximum LDAP results returned per page by this LDAP directory provider. |
| `server.auth.ldap.providers[].pool.max_conns` | `int` | `0` | No | Maximum number of concurrent connections maintained by this LDAP directory provider. |
| `server.auth.ldap.providers[].pool.max_idle` | `int` | `0` | No | Maximum idle database connections retained by this LDAP directory provider. |
| `server.auth.ldap.providers[].pool.reconnect` | `bool` | `false` | No | Whether this LDAP directory provider reconnects after a lost LDAP connection. |
| `server.auth.ldap.providers[].request_timeout` | `string` | `""` | No | Maximum time allowed for a request made by this LDAP directory provider. |
| `server.auth.ldap.providers[].role_mapping` | `map[string][]string` | `null` | No | Mapping from external identity groups to local roles for this LDAP directory provider. |
| `server.auth.ldap.providers[].server` | `string` | `""` | No | Server endpoint used by this LDAP directory provider. |
| `server.auth.ldap.providers[].tls_mode` | `string` | `""` | No | TLS verification mode used by this LDAP directory provider. |
| `server.auth.ldap.providers[].tls_verify` | `bool` | `false` | No | Whether this LDAP directory provider verifies the server certificate. |
| `server.auth.ldap.providers[].user_filter` | `string` | `""` | No | LDAP filter used by this LDAP directory provider to find user accounts. |
| `server.auth.ldap.providers[].username_resolution.allow_custom_on_first_login` | `bool` | `false` | No | Whether this LDAP directory provider lets a user choose a local username at first sign-in. |
| `server.auth.ldap.providers[].username_resolution.mode` | `string` | `""` | No | Selects the operating mode for this LDAP directory provider. |
| `server.auth.oidc.enabled` | `bool` | `false` | No | Whether OpenID Connect sign-in is enabled. |
| `server.auth.oidc.providers` | `[]config.OIDCProviderConfig` | `null` | No | OIDC identity-provider entries; a family and provider must both be enabled. |
| `server.auth.oidc.providers[].admin_groups` | `[]string` | `null` | No | External identity groups whose members receive administrator access through this OpenID Connect provider. |
| `server.auth.oidc.providers[].auto_register` | `bool` | `false` | No | Whether this OpenID Connect provider creates a local account after a successful first sign-in. |
| `server.auth.oidc.providers[].backchannel_logout` | `bool` | `false` | No | Whether this OpenID Connect provider accepts provider back-channel logout events. |
| `server.auth.oidc.providers[].claims_mapping` | `map[string]string` | `null` | No | Mapping from OpenID Connect claims to local account fields for this OpenID Connect provider. |
| `server.auth.oidc.providers[].client_id` | `string` | `""` | No | Client identifier registered for this OpenID Connect provider. |
| `server.auth.oidc.providers[].clock_skew` | `string` | `""` | No | Clock difference allowed when validating assertions or tokens for this OpenID Connect provider. |
| `server.auth.oidc.providers[].discovery_cache_ttl` | `string` | `""` | No | How long this OpenID Connect provider caches provider discovery metadata. |
| `server.auth.oidc.providers[].discovery_url` | `string` | `""` | No | OpenID Provider discovery document URL used by this OpenID Connect provider. |
| `server.auth.oidc.providers[].display_name` | `string` | `""` | No | Human-readable name displayed for this OpenID Connect provider. |
| `server.auth.oidc.providers[].enabled` | `bool` | `false` | No | Whether this OpenID Connect provider is enabled. |
| `server.auth.oidc.providers[].issuer` | `string` | `""` | No | Expected issuer identifier for tokens accepted by this OpenID Connect provider. |
| `server.auth.oidc.providers[].name` | `string` | `""` | No | Name displayed for this OpenID Connect provider. |
| `server.auth.oidc.providers[].pkce` | `bool` | `false` | No | Whether this OpenID Connect provider requires PKCE for authorization requests. |
| `server.auth.oidc.providers[].redirect_uri` | `string` | `""` | No | Callback URL registered for this OpenID Connect provider. |
| `server.auth.oidc.providers[].revoke_sessions_on_delete` | `bool` | `false` | No | Whether this OpenID Connect provider revokes local sessions when a provider account is deleted. |
| `server.auth.oidc.providers[].role_mapping` | `map[string][]string` | `null` | No | Mapping from external identity groups to local roles for this OpenID Connect provider. |
| `server.auth.oidc.providers[].rp_initiated_logout` | `bool` | `false` | No | Whether this OpenID Connect provider supports logout initiated by the relying party. |
| `server.auth.oidc.providers[].scopes` | `[]string` | `null` | No | OpenID scopes requested by this OpenID Connect provider. |
| `server.auth.oidc.providers[].token_refresh_interval` | `string` | `""` | No | Interval at which this OpenID Connect provider refreshes provider tokens. |
| `server.auth.oidc.providers[].use_nonce` | `bool` | `false` | No | Whether this OpenID Connect provider validates the OIDC nonce claim. |
| `server.auth.oidc.providers[].use_state` | `bool` | `false` | No | Whether this OpenID Connect provider validates the OIDC state value. |
| `server.auth.oidc.providers[].username_resolution.allow_custom_on_first_login` | `bool` | `false` | No | Whether this OpenID Connect provider lets a user choose a local username at first sign-in. |
| `server.auth.oidc.providers[].username_resolution.mode` | `string` | `""` | No | Selects the operating mode for this OpenID Connect provider. |
| `server.auth.saml.enabled` | `bool` | `false` | No | Whether SAML sign-in is enabled. |
| `server.auth.saml.providers` | `[]config.SAMLProviderConfig` | `null` | No | SAML identity-provider entries; a family and provider must both be enabled. |
| `server.auth.saml.providers[].acs_url` | `string` | `""` | No | Assertion Consumer Service URL for this SAML identity provider. |
| `server.auth.saml.providers[].admin_groups` | `[]string` | `null` | No | External identity groups whose members receive administrator access through this SAML identity provider. |
| `server.auth.saml.providers[].allow_idp_initiated` | `bool` | `false` | No | Whether this SAML identity provider accepts identity-provider-initiated sign-in. |
| `server.auth.saml.providers[].attribute_mapping` | `map[string]string` | `null` | No | Mapping from SAML attributes to local account fields for this SAML identity provider. |
| `server.auth.saml.providers[].auto_generate_cert` | `bool` | `false` | No | Whether this SAML identity provider generates a Service Provider certificate when none is configured. |
| `server.auth.saml.providers[].auto_register` | `bool` | `false` | No | Whether this SAML identity provider creates a local account after a successful first sign-in. |
| `server.auth.saml.providers[].cert_expiry_days` | `int` | `0` | No | Certificate renewal threshold, in days before expiry, for this SAML identity provider. |
| `server.auth.saml.providers[].clock_skew` | `string` | `""` | No | Clock difference allowed when validating assertions or tokens for this SAML identity provider. |
| `server.auth.saml.providers[].display_name` | `string` | `""` | No | Human-readable name displayed for this SAML identity provider. |
| `server.auth.saml.providers[].enabled` | `bool` | `false` | No | Whether this SAML identity provider is enabled. |
| `server.auth.saml.providers[].idp_metadata_url` | `string` | `""` | No | URL from which this SAML identity provider loads identity-provider metadata. |
| `server.auth.saml.providers[].idp_metadata_xml` | `string` | `""` | No | Identity-provider metadata XML supplied directly to this SAML identity provider. |
| `server.auth.saml.providers[].idp_slo_url` | `string` | `""` | No | Identity-provider single-logout endpoint used by this SAML identity provider. |
| `server.auth.saml.providers[].name` | `string` | `""` | No | Name displayed for this SAML identity provider. |
| `server.auth.saml.providers[].nameid_format` | `string` | `""` | No | NameID format requested by this SAML identity provider. |
| `server.auth.saml.providers[].role_mapping` | `map[string][]string` | `null` | No | Mapping from external identity groups to local roles for this SAML identity provider. |
| `server.auth.saml.providers[].sign_requests` | `bool` | `false` | No | Whether this SAML identity provider signs outbound SAML requests. |
| `server.auth.saml.providers[].slo_enabled` | `bool` | `false` | No | Whether this SAML identity provider supports single logout. |
| `server.auth.saml.providers[].sp_cert_path` | `string` | `""` | No | Path to the Service Provider certificate used by this SAML identity provider. |
| `server.auth.saml.providers[].sp_entity_id` | `string` | `""` | No | Service Provider entity identifier advertised by this SAML identity provider. |
| `server.auth.saml.providers[].sp_key_path` | `string` | `""` | No | Path to the Service Provider private key used by this SAML identity provider. |
| `server.auth.saml.providers[].username_resolution.allow_custom_on_first_login` | `bool` | `false` | No | Whether this SAML identity provider lets a user choose a local username at first sign-in. |
| `server.auth.saml.providers[].username_resolution.mode` | `string` | `""` | No | Selects the operating mode for this SAML identity provider. |
| `server.auth.saml.providers[].want_assertions_signed` | `bool` | `false` | No | Whether this SAML identity provider requires signed SAML assertions. |

### `server.backup`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.backup.encryption.enabled` | `bool` | `false` | No | Whether scheduled-backup encryption is enabled. |
| `server.backup.retention.keep_monthly` | `int` | `0` | No | Number of monthly scheduled-backup retention archives to keep. |
| `server.backup.retention.keep_weekly` | `int` | `0` | No | Number of weekly scheduled-backup retention archives to keep. |
| `server.backup.retention.keep_yearly` | `int` | `0` | No | Number of yearly scheduled-backup retention archives to keep. |
| `server.backup.retention.max_backups` | `int` | `1` | No | Maximum number of scheduled-backup retention archives to retain. |
| `server.backup.retention.max_total_size` | `string` | `"10%"` | No | Maximum combined storage size allowed for scheduled-backup retention. |

### `server.baseurl`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.baseurl` | `string` | `"/"` | No | Base URL used when generating links outside an HTTP request. |

### `server.branding`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.branding.content.about` | `string` | `""` | No | About-page text shown by custom public-page content. |
| `server.branding.content.footer` | `string` | `""` | No | Footer text shown by custom public-page content. |
| `server.branding.content.privacy` | `string` | `""` | No | Privacy-page text shown by custom public-page content. |
| `server.branding.content.terms` | `string` | `""` | No | Terms-page text shown by custom public-page content. |
| `server.branding.description` | `string` | `"A self-hosted, privacy-respecting internet speed testing service and a free, open-source alternative to commercial speed test sites."` | No | Operator note shown for site branding. |
| `server.branding.favicon` | `string` | `""` | No | Favicon asset URL or path used by site branding. |
| `server.branding.logo` | `string` | `""` | No | Logo asset URL or path used by site branding. |
| `server.branding.tagline` | `string` | `""` | No | Short brand tagline displayed by site branding. |
| `server.branding.title` | `string` | `"casspeed"` | No | Title displayed for site branding. |

### `server.cache`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.cache.cluster` | `bool` | `false` | No | Sets the cluster mode for the application cache. |
| `server.cache.cluster_nodes` | `[]string` | `[]` | No | Node addresses used to form the the application cache cluster. |
| `server.cache.db` | `int` | `0` | No | Logical database number selected for the application cache. |
| `server.cache.host` | `string` | `"localhost"` | No | Hostname of the service used by the application cache. |
| `server.cache.min_idle` | `int` | `2` | No | Minimum idle connections maintained by the application cache. |
| `server.cache.password` | `string` | `""` | No | Password used to authenticate the application cache; keep it in `secrets.yml`. |
| `server.cache.pool_size` | `int` | `10` | No | Maximum connection-pool size used by the application cache. |
| `server.cache.port` | `int` | `6379` | No | Network port used by the application cache. |
| `server.cache.prefix` | `string` | `"casspeed:"` | No | Key prefix used by the application cache to separate its cache entries. |
| `server.cache.timeout` | `string` | `"5s"` | No | Maximum time allowed for the application cache to complete. |
| `server.cache.tls` | `bool` | `false` | No | Whether TLS is used by the application cache. |
| `server.cache.tls_ca` | `string` | `""` | No | Path to the CA certificate used to verify the application cache. |
| `server.cache.tls_cert` | `string` | `""` | No | Path to the TLS client certificate used by the application cache. |
| `server.cache.tls_key` | `string` | `""` | No | Path to the TLS private key used by the application cache. |
| `server.cache.tls_skip_verify` | `bool` | `true` | No | Whether the application cache accepts certificates without verifying the server identity. |
| `server.cache.ttl` | `string` | `"1h"` | No | Default time-to-live applied to entries created by the application cache. |
| `server.cache.type` | `string` | `"memory"` | No | Selects the protocol or entry type for the application cache. |
| `server.cache.url` | `string` | `""` | No | Cache connection URL; credentials in the URL are stored in `secrets.yml`. |
| `server.cache.username` | `string` | `""` | No | Username used to authenticate the application cache. |

### `server.cluster`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.cluster.display_name` | `string` | `""` | No | Human-readable name displayed for cluster node identity and discovery. |
| `server.cluster.node_id` | `string` | `""` | No | Stable identifier for this node in cluster node identity and discovery. |
| `server.cluster.prune_after` | `string` | `"1h"` | No | How long cluster node identity and discovery keeps an inactive node before pruning it. |
| `server.cluster.public_url` | `string` | `""` | No | Publicly reachable URL used to identify this node in cluster node identity and discovery. |

### `server.compliance`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.compliance` | `map[string]bool` | `null` | No | Sets the compliance for compliance reporting. |

### `server.contact`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.contact.abuse.email` | `string` | `""` | No | Contact address used for the abuse-report contact channel certificate requests. |
| `server.contact.abuse.webhooks` | `map[string]string` | `{}` | No | Webhook destinations used by the abuse-report contact channel. |
| `server.contact.admin.email` | `string` | `"admin@9bcbefb03c6a"` | No | Contact address used for the administrator contact channel certificate requests. |
| `server.contact.admin.webhooks` | `map[string]string` | `{}` | No | Webhook destinations used by the administrator contact channel. |
| `server.contact.dpo.email` | `string` | `""` | No | Contact address used for the data-protection contact channel certificate requests. |
| `server.contact.dpo.name` | `string` | `""` | No | Name displayed for the data-protection contact channel. |
| `server.contact.general.email` | `string` | `""` | No | Contact address used for the general contact channel certificate requests. |
| `server.contact.general.webhooks` | `map[string]string` | `{}` | No | Webhook destinations used by the general contact channel. |
| `server.contact.security.email` | `string` | `"security@9bcbefb03c6a"` | No | Contact address used for the security-report contact channel certificate requests. |
| `server.contact.security.webhooks` | `map[string]string` | `{}` | No | Webhook destinations used by the security-report contact channel. |

### `server.daemonize`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.daemonize` | `bool` | `false` | Yes | Whether the server process detaches from the terminal. |

### `server.database`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.database.driver` | `string` | `"file"` | Yes | Database backend; the default \`file\` alias selects SQLite for a single node. |
| `server.database.host` | `string` | `""` | Yes | Hostname of the service used by the application database connection. |
| `server.database.max_idle` | `int` | `5` | Yes | Maximum idle database connections retained by the application database connection. |
| `server.database.max_lifetime` | `string` | `"5m"` | Yes | Maximum lifetime of a database connection used by the application database connection. |
| `server.database.max_open` | `int` | `25` | Yes | Maximum open database connections allowed for the application database connection. |
| `server.database.name` | `string` | `""` | Yes | Name displayed for the application database connection. |
| `server.database.password` | `string` | `""` | Yes | Password used to authenticate the application database connection; keep it in `secrets.yml`. |
| `server.database.port` | `int` | `0` | Yes | Network port used by the application database connection. |
| `server.database.ssl_ca` | `string` | `""` | Yes | Path to the database CA certificate used by the application database connection. |
| `server.database.ssl_cert` | `string` | `""` | Yes | Path to the database client certificate used by the application database connection. |
| `server.database.ssl_key` | `string` | `""` | Yes | Path to the database client private key used by the application database connection. |
| `server.database.sslmode` | `string` | `""` | Yes | TLS verification mode used for the database connection. |
| `server.database.token` | `string` | `""` | Yes | Credential used by the application database connection; keep it in `secrets.yml`. |
| `server.database.url` | `string` | `""` | Yes | Database connection URL; credentials in the URL are stored in `secrets.yml`. |
| `server.database.username` | `string` | `""` | Yes | Username used to authenticate the application database connection. |

### `server.fqdn`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.fqdn` | `string` | `"9bcbefb03c6a"` | No | Public fully qualified hostname used for canonical server URLs. |

### `server.geoip`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.geoip.allow_countries` | `[]string` | `[]` | No | Countries allowed by GeoIP-based country and network policy. |
| `server.geoip.content_restrictions` | `map[string][]string` | `{}` | No | Content access restrictions applied by GeoIP-based country and network policy. |
| `server.geoip.deny_countries` | `[]string` | `[]` | No | Countries denied by GeoIP-based country and network policy. |
| `server.geoip.presets` | `map[string][]string` | `{}` | No | Named policy presets available to GeoIP-based country and network policy. |
| `server.geoip.tor_behavior` | `string` | `"allow"` | No | Policy applied by GeoIP-based country and network policy to Tor-origin traffic. |
| `server.geoip.unknown_behavior` | `string` | `"allow"` | No | Policy applied by GeoIP-based country and network policy when GeoIP cannot identify a request. |

### `server.group`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.group` | `string` | `"auto"` | No | Operating-system group used for server-owned files and service access. |

### `server.healthz`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.healthz.root.enabled` | `bool` | `false` | No | Whether `/healthz` aliases the server health endpoint. |

### `server.i18n`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.i18n.available_languages` | `[]string` | `["ar","de","en","es","fr","it"]` | No | Languages offered by server language selection. |
| `server.i18n.default_language` | `string` | `"en"` | No | Language selected for server language selection when a request has no language preference. |

### `server.i2p`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.i2p.binary` | `string` | `""` | No | Executable path used to start the I2P hidden service. |
| `server.i2p.bootstrap_timeout` | `int` | `300` | No | Maximum startup time allowed for the I2P hidden service. |
| `server.i2p.enabled` | `bool` | `true` | No | Whether the I2P hidden service is enabled. |
| `server.i2p.expose` | `bool` | `false` | No | Whether the I2P hidden service publishes its overlay address through autodiscovery. |
| `server.i2p.inbound_length` | `int` | `3` | No | Number of inbound hops used by the I2P hidden service. |
| `server.i2p.inbound_quantity` | `int` | `5` | No | Number of inbound tunnels maintained by the I2P hidden service. |
| `server.i2p.outbound_length` | `int` | `3` | No | Number of outbound hops used by the I2P hidden service. |
| `server.i2p.outbound_quantity` | `int` | `5` | No | Number of outbound tunnels maintained by the I2P hidden service. |
| `server.i2p.sam_address` | `string` | `"127.0.0.1:7656"` | No | SAM bridge address used by the I2P hidden service. |
| `server.i2p.signature_type` | `int` | `7` | No | Cryptographic signature type used by the I2P hidden service. |
| `server.i2p.virtual_port` | `int` | `80` | No | Virtual service port advertised by the I2P hidden service. |

### `server.limits`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.limits.idle_timeout` | `string` | `"120s"` | No | Maximum idle connection duration for HTTP server request limits. |
| `server.limits.max_active_requests` | `*int` | `null` | No | Maximum number of requests processed concurrently by HTTP server request limits. |
| `server.limits.max_body_size` | `string` | `"10MB"` | No | Maximum request-body size accepted by HTTP server request limits. |
| `server.limits.read_timeout` | `string` | `"30s"` | No | Maximum time allowed to read a request for HTTP server request limits. |
| `server.limits.write_timeout` | `string` | `"30s"` | No | Maximum time allowed to write a response for HTTP server request limits. |

### `server.logs`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.logs.access.custom` | `string` | `""` | No | Custom fields included by access-log output and rotation. |
| `server.logs.access.enabled` | `*bool` | `null` | No | Whether access-log output and rotation is enabled. |
| `server.logs.access.filename` | `string` | `"access.log"` | No | Log file path used by access-log output and rotation. |
| `server.logs.access.format` | `string` | `"apache"` | No | Record format used by access-log output and rotation. |
| `server.logs.access.keep` | `string` | `""` | No | Number of access-log output and rotation entries to retain during rotation. |
| `server.logs.access.rotate` | `string` | `"monthly"` | No | Whether access-log output and rotation rotates its log file when its size limit is reached. |
| `server.logs.audit.compress` | `bool` | `false` | No | Whether audit-log output and rotation compresses rotated log files. |
| `server.logs.audit.custom` | `string` | `""` | No | Custom fields included by audit-log output and rotation. |
| `server.logs.audit.enabled` | `bool` | `true` | No | Whether audit-log output and rotation is enabled. |
| `server.logs.audit.filename` | `string` | `"audit.log"` | No | Log file path used by audit-log output and rotation. |
| `server.logs.audit.format` | `string` | `"json"` | No | Record format used by audit-log output and rotation. |
| `server.logs.audit.group` | `string` | `""` | No | Group name used to assign access for audit-log output and rotation. |
| `server.logs.audit.keep` | `string` | `"none"` | No | Number of audit-log output and rotation entries to retain during rotation. |
| `server.logs.audit.rotate` | `string` | `"daily"` | No | Whether audit-log output and rotation rotates its log file when its size limit is reached. |
| `server.logs.debug.custom` | `string` | `""` | No | Custom fields included by debug-log output and rotation. |
| `server.logs.debug.enabled` | `*bool` | `false` | No | Whether debug-log output and rotation is enabled. |
| `server.logs.debug.filename` | `string` | `"debug.log"` | No | Log file path used by debug-log output and rotation. |
| `server.logs.debug.format` | `string` | `"text"` | No | Record format used by debug-log output and rotation. |
| `server.logs.debug.keep` | `string` | `""` | No | Number of debug-log output and rotation entries to retain during rotation. |
| `server.logs.debug.rotate` | `string` | `""` | No | Whether debug-log output and rotation rotates its log file when its size limit is reached. |
| `server.logs.defaults.custom` | `string` | `""` | No | Custom fields included by default log retention and rotation. |
| `server.logs.defaults.keep` | `string` | `"none"` | No | Number of default log retention and rotation entries to retain during rotation. |
| `server.logs.defaults.rotate` | `string` | `"weekly,50MB"` | No | Whether default log retention and rotation rotates its log file when its size limit is reached. |
| `server.logs.error.custom` | `string` | `""` | No | Custom fields included by error-log output and rotation. |
| `server.logs.error.enabled` | `*bool` | `null` | No | Whether error-log output and rotation is enabled. |
| `server.logs.error.filename` | `string` | `"error.log"` | No | Log file path used by error-log output and rotation. |
| `server.logs.error.format` | `string` | `"text"` | No | Record format used by error-log output and rotation. |
| `server.logs.error.keep` | `string` | `""` | No | Number of error-log output and rotation entries to retain during rotation. |
| `server.logs.error.rotate` | `string` | `""` | No | Whether error-log output and rotation rotates its log file when its size limit is reached. |
| `server.logs.level` | `string` | `""` | No | Minimum severity written by server logging. |
| `server.logs.remote.loki.auth.bearer_token` | `string` | `""` | No | Bearer token used by Loki remote-log authentication; keep it in `secrets.yml`. |
| `server.logs.remote.loki.auth.password` | `string` | `""` | No | Password used to authenticate Loki remote-log authentication; keep it in `secrets.yml`. |
| `server.logs.remote.loki.auth.type` | `string` | `"none"` | No | Selects the protocol or entry type for Loki remote-log authentication. |
| `server.logs.remote.loki.auth.username` | `string` | `""` | No | Username used to authenticate Loki remote-log authentication. |
| `server.logs.remote.loki.batch_size` | `int` | `1000` | No | Maximum number of log records sent in one remote Loki log delivery batch. |
| `server.logs.remote.loki.enabled` | `bool` | `false` | No | Whether remote Loki log delivery is enabled. |
| `server.logs.remote.loki.flush_interval` | `string` | `"1s"` | No | Interval at which remote Loki log delivery flushes queued log records. |
| `server.logs.remote.loki.labels` | `map[string]string` | `{"environment":"","service":"casspeed"}` | No | Static labels attached to records sent by remote Loki log delivery. |
| `server.logs.remote.loki.push_url` | `string` | `""` | No | Loki push endpoint used by remote Loki log delivery. |
| `server.logs.remote.loki.queue_capacity` | `int` | `10000` | No | Maximum queued records buffered by remote Loki log delivery. |
| `server.logs.remote.loki.tenant_id` | `string` | `""` | No | Tenant identifier sent with remote Loki log delivery requests. |
| `server.logs.remote.syslog.address` | `string` | `""` | No | Network address used by remote syslog delivery. |
| `server.logs.remote.syslog.app_name` | `string` | `"casspeed"` | No | Application name attached to messages sent by remote syslog delivery. |
| `server.logs.remote.syslog.enabled` | `bool` | `false` | No | Whether remote syslog delivery is enabled. |
| `server.logs.remote.syslog.facility` | `string` | `"user"` | No | Syslog facility assigned to messages from remote syslog delivery. |
| `server.logs.remote.syslog.tls.ca_file` | `string` | `""` | No | Path to the certificate authority bundle used by remote syslog TLS. |
| `server.logs.remote.syslog.tls.client_cert_file` | `string` | `""` | No | Path to the client certificate used by remote syslog TLS. |
| `server.logs.remote.syslog.tls.client_key_file` | `string` | `""` | No | Path to the client private key used by remote syslog TLS. |
| `server.logs.remote.syslog.tls.verify_peer` | `bool` | `true` | No | Whether remote syslog TLS verifies the remote peer certificate. |
| `server.logs.remote.syslog.transport` | `string` | `"udp"` | No | Transport protocol used by remote syslog delivery. |
| `server.logs.security.custom` | `string` | `""` | No | Custom fields included by security-log output and rotation. |
| `server.logs.security.enabled` | `*bool` | `null` | No | Whether security-log output and rotation is enabled. |
| `server.logs.security.filename` | `string` | `"security.log"` | No | Log file path used by security-log output and rotation. |
| `server.logs.security.format` | `string` | `"fail2ban"` | No | Record format used by security-log output and rotation. |
| `server.logs.security.keep` | `string` | `""` | No | Number of security-log output and rotation entries to retain during rotation. |
| `server.logs.security.rotate` | `string` | `""` | No | Whether security-log output and rotation rotates its log file when its size limit is reached. |
| `server.logs.server.custom` | `string` | `""` | No | Custom fields included by server-log output and rotation. |
| `server.logs.server.enabled` | `*bool` | `null` | No | Whether server-log output and rotation is enabled. |
| `server.logs.server.filename` | `string` | `"server.log"` | No | Log file path used by server-log output and rotation. |
| `server.logs.server.format` | `string` | `"text"` | No | Record format used by server-log output and rotation. |
| `server.logs.server.keep` | `string` | `""` | No | Number of server-log output and rotation entries to retain during rotation. |
| `server.logs.server.rotate` | `string` | `""` | No | Whether server-log output and rotation rotates its log file when its size limit is reached. |

### `server.maintenance`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.maintenance.cleanup.disk_threshold` | `int` | `90` | No | Free-disk threshold that triggers maintenance cleanup. |
| `server.maintenance.cleanup.log_retention_days` | `int` | `7` | No | Number of days maintenance cleanup retains logs. |
| `server.maintenance.notify.on_enter` | `bool` | `true` | No | Whether maintenance notifications notifies administrators when maintenance begins. |
| `server.maintenance.notify.on_exit` | `bool` | `true` | No | Whether maintenance notifications notifies administrators when maintenance ends. |
| `server.maintenance.self_healing.max_attempts` | `int` | `0` | No | Maximum recovery attempts made by database self-healing retries. |
| `server.maintenance.self_healing.retry_interval` | `string` | `"30s"` | No | Interval between database self-healing retries recovery attempts. |

### `server.metrics`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.metrics.auth.allow_unauthenticated` | `bool` | `false` | No | Whether requests to metrics endpoint authentication may omit authentication. |
| `server.metrics.duration_buckets` | `[]float64` | `[0.001,0.005,0.01,0.025,0.05,0.1,0.25,0.5,1,2.5,5,10]` | No | Histogram bucket boundaries used by Prometheus metrics collection for request durations. |
| `server.metrics.enabled` | `bool` | `true` | No | Whether Prometheus metrics collection is enabled. |
| `server.metrics.include_runtime` | `bool` | `true` | No | Whether Prometheus metrics collection includes Go runtime metrics. |
| `server.metrics.include_system` | `bool` | `true` | No | Whether Prometheus metrics collection includes host-system metrics. |
| `server.metrics.loki.max_age` | `string` | `"1h"` | No | Maximum age of records accepted by metrics delivery to Loki. |
| `server.metrics.loki.max_entries` | `int` | `1000` | No | Maximum number of records retained by metrics delivery to Loki. |
| `server.metrics.root.enabled` | `bool` | `true` | No | Whether the root metrics alias is enabled. |
| `server.metrics.size_buckets` | `[]int64` | `[100,1000,10000,100000,1000000,10000000]` | No | Histogram bucket boundaries used by Prometheus metrics collection for response sizes. |

### `server.mode`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.mode` | `string` | `"production"` | No | production, development, or debug |

### `server.notifications`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.notifications.backup_failure` | `bool` | `true` | No | Whether event notifications notifies administrators after a failed backup. |
| `server.notifications.backup_success` | `bool` | `false` | No | Whether event notifications notifies administrators after a successful backup. |
| `server.notifications.email.events` | `map[string]bool` | `{"backup_complete":false,"backup_failed":true,"login_alert":true,"password_changed":true,"recovery_key_used":true,"recovery_keys_low":true,"scheduler_error":true,"security_alert":true,"shutdown":false,"ssl_expiring":true,"ssl_renewal_failed":true,"ssl_renewed":false,"startup":false,"token_regenerated":true,"two_factor_changed":true,"update_available":false,"update_failed":true,"update_installed":true,"update_staged":true,"welcome":true}` | No | Notification events enabled for notification email delivery. |
| `server.notifications.email.from.email` | `string` | `"no-reply@9bcbefb03c6a"` | No | Contact address used for outgoing notification identity certificate requests. |
| `server.notifications.email.from.name` | `string` | `"CasSpeed"` | No | Name displayed for outgoing notification identity. |
| `server.notifications.email.smtp.host` | `string` | `""` | No | Hostname of the service used by outgoing SMTP delivery. |
| `server.notifications.email.smtp.password` | `string` | `""` | No | Password used to authenticate outgoing SMTP delivery; keep it in `secrets.yml`. |
| `server.notifications.email.smtp.port` | `int` | `587` | No | Network port used by outgoing SMTP delivery. |
| `server.notifications.email.smtp.tls` | `string` | `"auto"` | No | Whether TLS is used by outgoing SMTP delivery. |
| `server.notifications.email.smtp.username` | `string` | `""` | No | Username used to authenticate outgoing SMTP delivery. |
| `server.notifications.retention_days` | `int` | `30` | No | Number of days event notifications retains notification history. |
| `server.notifications.security_alerts` | `bool` | `true` | No | Whether event notifications sends security alert notifications. |
| `server.notifications.ssl_expiring` | `bool` | `true` | No | Whether event notifications notifies administrators about expiring certificates. |
| `server.notifications.ssl_expiring_days` | `int` | `7` | No | Days-before-expiry thresholds that trigger event notifications. |
| `server.notifications.ssl_renewal_failure` | `bool` | `true` | No | Whether event notifications notifies administrators after certificate renewal fails. |
| `server.notifications.update_available` | `bool` | `false` | No | Whether event notifications notifies administrators when an update is available. |
| `server.notifications.webui.duration` | `int` | `3` | No | Display duration for WebUI toast notifications. |
| `server.notifications.webui.position` | `string` | `"top-right"` | No | Screen position used by WebUI toast notifications. |
| `server.notifications.webui.warning_duration` | `int` | `5` | No | Display duration for warning-level WebUI toast notifications. |

### `server.pages`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.pages.contact.antispam.ban_hours` | `int` | `24` | No | Hours an abusive sender is blocked by contact-form abuse prevention. |
| `server.pages.contact.antispam.blocked_email_domains` | `[]string` | `null` | No | Email domains rejected by contact-form abuse prevention. |
| `server.pages.contact.antispam.blocked_words` | `[]string` | `null` | No | Words that cause contact-form abuse prevention to reject or review a submission. |
| `server.pages.contact.antispam.duplicate_window_hours` | `int` | `24` | No | Hours during which contact-form abuse prevention treats repeated submissions as duplicates. |
| `server.pages.contact.antispam.global` | `int` | `60` | No | Whether contact-form abuse prevention applies the global contact-form limit. |
| `server.pages.contact.antispam.honeypot` | `bool` | `true` | No | Whether contact-form abuse prevention uses a hidden anti-bot field. |
| `server.pages.contact.antispam.max_age_seconds` | `int` | `43200` | No | Maximum age of a form token accepted by contact-form abuse prevention. |
| `server.pages.contact.antispam.max_links` | `int` | `10` | No | Maximum links allowed in a submission handled by contact-form abuse prevention. |
| `server.pages.contact.antispam.min_fill_seconds` | `int` | `3` | No | Minimum time a form must remain open before contact-form abuse prevention accepts a submission. |
| `server.pages.contact.antispam.per_email` | `int` | `3` | No | Per-email submission limit applied by contact-form abuse prevention. |
| `server.pages.contact.antispam.per_ip` | `int` | `5` | No | Per-IP submission limit applied by contact-form abuse prevention. |
| `server.pages.contact.antispam.reject_markup` | `bool` | `true` | No | Whether contact-form abuse prevention rejects markup in submissions. |
| `server.pages.contact.antispam.review_max_seconds` | `int` | `900` | No | Maximum review delay applied by contact-form abuse prevention. |
| `server.pages.contact.antispam.review_min_seconds` | `int` | `2` | No | Minimum review delay applied by contact-form abuse prevention. |
| `server.pages.contact.antispam.strikes` | `int` | `3` | No | Number of abuse strikes before contact-form abuse prevention blocks a sender. |
| `server.pages.contact.antispam.window` | `string` | `"1h"` | No | Time window used to count requests for contact-form abuse prevention. |
| `server.pages.contact.captcha` | `string` | `"simple"` | No | CAPTCHA provider selected for the public contact form. |
| `server.pages.contact.captcha_secret_key` | `string` | `""` | No | Private CAPTCHA verification key used by the public contact form; keep it in `secrets.yml`. |
| `server.pages.contact.captcha_site_key` | `string` | `""` | No | Public CAPTCHA site key used by the public contact form. |
| `server.pages.contact.enabled` | `bool` | `true` | No | Whether the public contact form is enabled. |
| `server.pages.contact.success_message` | `string` | `"Thank you for your message. We'll respond soon."` | No | Confirmation shown after the public contact form accepts a submission. |
| `server.pages.help.content` | `string` | `""` | No | Content inserted into the public help page. |
| `server.pages.help.mcp` | `string` | `""` | No | Whether the help page describes the MCP endpoint. |
| `server.pages.security_policy` | `string` | `""` | No | Whether the public security-disclosure policy page is enabled. |

### `server.pidfile`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.pidfile` | `bool` | `true` | Yes | Filesystem path where the server writes its process ID. |

### `server.port`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.port` | `number or string` | `"random unused port in 64000–64999; 80 in application containers"` | Yes | HTTP/HTTPS listener port. |

### `server.public_origin` and `server.url_detection`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.public_origin` | `string` | `""` | No | Fixed absolute origin for user activation links; HTTPS is required for clearnet hosts. It has no environment-variable override. |
| `server.url_detection.learning` | `bool` | `true` | No | Learn host patterns from trusted reverse-proxy requests. |
| `server.url_detection.min_samples` | `int` | `3` | No | Minimum in-window requests required before inferring a wildcard domain. |
| `server.url_detection.sample_window` | `string` | `"5m"` | No | Time window used for trusted-proxy host-pattern samples. |
| `server.url_detection.log_changes` | `bool` | `true` | No | Log newly learned trusted-proxy origins. |
| `server.url_detection.live_reload` | `bool` | `true` | No | Apply newly learned origin and wildcard state without restarting. |

The URL Detection page is `/server/{admin_path}/url`. If `server.public_origin` is empty, absolute activation links use the first valid `DOMAIN` hostname and the no-request scheme order: configured public origin, the server's HTTPS listener, the most recently reported trusted-proxy scheme, then HTTP. An invalid file value is warned about and treated as unset. See [server administration](admin.md#url-detection) for the operator workflow.

### `server.privacy`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.privacy.consent.buttons.accept` | `string` | `"I Agree"` | No | Text shown on the consent-accept action in the privacy-consent notice. |
| `server.privacy.consent.buttons.decline` | `string` | `"Decline"` | No | Text shown on the consent-decline action in the privacy-consent notice. |
| `server.privacy.consent.message` | `string` | `"In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold."` | No | Announcement text displayed by the privacy-consent notice. |
| `server.privacy.consent.message_if_sold` | `string` | `"In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy."` | No | Sets the message if sold for the privacy-consent notice. |
| `server.privacy.consent.policy.text` | `string` | `"Privacy Policy"` | No | Text displayed by the privacy-consent notice. |
| `server.privacy.consent.policy.url` | `string` | `"/server/privacy"` | No | URL used by the privacy-consent notice. |
| `server.privacy.consent.policy.version` | `string` | `"1"` | No | Disclosure version recorded for the privacy-consent notice. |
| `server.privacy.consent.position` | `string` | `"bottom"` | No | Screen position used by the privacy-consent notice. |
| `server.privacy.consent.preferences_text` | `string` | `"Manage Preferences"` | No | Text used for the consent preferences action in the privacy-consent notice. |
| `server.privacy.consent.show_preferences` | `bool` | `true` | No | Whether the privacy-consent notice displays a preferences link. |
| `server.privacy.consent.show_until_acknowledged` | `bool` | `true` | No | Whether the privacy-consent notice stays visible until the visitor responds. |
| `server.privacy.cookies.analytics.description` | `string` | `"Help us understand how visitors use our site to improve the experience."` | No | Operator note shown for the analytics-cookie explanation. |
| `server.privacy.cookies.analytics.description_suffix_not_sold` | `string` | `"Analytics data is anonymized and never sold."` | No | Sets the text appended when data is not sold for the analytics-cookie explanation. |
| `server.privacy.cookies.analytics.description_suffix_sold` | `string` | `"Analytics data may be shared with third parties."` | No | Sets the text appended when data may be sold for the analytics-cookie explanation. |
| `server.privacy.cookies.analytics.enabled` | `bool` | `true` | No | Whether the analytics-cookie explanation is enabled. |
| `server.privacy.cookies.essential.description` | `string` | `"Required for the site to function. Includes session management, security tokens (CSRF), and authentication. These cookies are strictly necessary and cannot be disabled."` | No | Operator note shown for the essential-cookie explanation. |
| `server.privacy.cookies.essential.enabled` | `bool` | `true` | No | Whether the essential-cookie explanation is enabled. |
| `server.privacy.cookies.preferences.description` | `string` | `"Remember your settings such as theme (dark/light), language, and UI preferences. Without it nothing is saved and the defaults apply on each visit."` | No | Operator note shown for the preference-cookie explanation. |
| `server.privacy.cookies.preferences.enabled` | `bool` | `true` | No | Whether the preference-cookie explanation is enabled. |
| `server.privacy.data.sharing` | `[]config.PrivacySharingRule` | `[{"condition":"analytics","when":"Tracking configured (server.tracking.type set) AND user consents","data":"Anonymized: page views, browser type, country"},{"condition":"email","when":"SMTP configured for sending emails","data":"Email address, message content"},{"condition":"user_initiated","when":"User explicitly shares content","data":"Whatever user chooses to share"}]` | No | Data-sharing disclosures displayed by data-sharing disclosures. |
| `server.privacy.data.sharing[].condition` | `string` | `""` | No | Condition that must apply for this data-sharing disclosure. |
| `server.privacy.data.sharing[].data` | `string` | `""` | No | Data categories covered by this privacy-sharing disclosure. |
| `server.privacy.data.sharing[].when` | `string` | `""` | No | When this data-sharing disclosure applies. |
| `server.privacy.data.sold` | `bool` | `false` | No | Whether the privacy notice states that data may be sold. |
| `server.privacy.data.stored_on_server` | `bool` | `true` | No | Whether the privacy notice states that data is stored on the server. |
| `server.privacy.retention.deletion_available` | `bool` | `true` | No | Whether privacy-data retention and export rights offers account-data deletion. |
| `server.privacy.retention.export_available` | `bool` | `true` | No | Whether privacy-data retention and export rights offers account-data export. |
| `server.privacy.retention.period` | `string` | `"Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months."` | No | Retention period applied by privacy-data retention and export rights. |
| `server.privacy.third_party.services` | `[]config.PrivacyThirdPartyService` | `[]` | No | Third-party services disclosed by third-party data disclosures. |
| `server.privacy.third_party.services[].data_sent` | `string` | `""` | No | Data sent to this third-party service. |
| `server.privacy.third_party.services[].name` | `string` | `""` | No | Name of the third party receiving data. |
| `server.privacy.third_party.services[].policy_url` | `string` | `""` | No | Privacy policy URL for this third-party service. |
| `server.privacy.third_party.services[].purpose` | `string` | `""` | No | Purpose for sending data to this third-party service. |

### `server.rate_limit`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.rate_limit.auth.login.requests` | `int` | `5` | No | Maximum requests allowed by login rate limiting during its configured window. |
| `server.rate_limit.auth.login.window` | `int` | `900` | No | Time window used to count requests for login rate limiting. |
| `server.rate_limit.auth.password_reset.requests` | `int` | `3` | No | Maximum requests allowed by password-reset rate limiting during its configured window. |
| `server.rate_limit.auth.password_reset.window` | `int` | `3600` | No | Time window used to count requests for password-reset rate limiting. |
| `server.rate_limit.auth.registration.requests` | `int` | `5` | No | Maximum requests allowed by registration rate limiting during its configured window. |
| `server.rate_limit.auth.registration.window` | `int` | `3600` | No | Time window used to count requests for registration rate limiting. |
| `server.rate_limit.auth_failures.requests` | `int` | `5` | No | Maximum requests allowed by HTTP request rate limiting during its configured window. |
| `server.rate_limit.auth_failures.window` | `int` | `900` | No | Time window used to count requests for HTTP request rate limiting. |
| `server.rate_limit.global_burst` | `int` | `240` | No | Maximum short-term burst allowed by HTTP request rate limiting. |
| `server.rate_limit.health.requests` | `int` | `120` | No | Maximum requests allowed by HTTP request rate limiting during its configured window. |
| `server.rate_limit.health.window` | `int` | `60` | No | Time window used to count requests for HTTP request rate limiting. |
| `server.rate_limit.read.requests` | `int` | `120` | No | Maximum requests allowed by HTTP request rate limiting during its configured window. |
| `server.rate_limit.read.window` | `int` | `60` | No | Time window used to count requests for HTTP request rate limiting. |
| `server.rate_limit.strict.requests` | `int` | `10` | No | Maximum requests allowed by HTTP request rate limiting during its configured window. |
| `server.rate_limit.strict.window` | `int` | `900` | No | Time window used to count requests for HTTP request rate limiting. |
| `server.rate_limit.write.requests` | `int` | `10` | No | Maximum requests allowed by HTTP request rate limiting during its configured window. |
| `server.rate_limit.write.window` | `int` | `60` | No | Time window used to count requests for HTTP request rate limiting. |

### `server.restore`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.restore.max_archive_size` | `string` | `"20GB"` | No | Maximum compressed archive size accepted by backup-archive restore limits. |
| `server.restore.max_expanded_size` | `string` | `"50GB"` | No | Maximum expanded data size accepted by backup-archive restore limits. |
| `server.restore.max_files` | `int64` | `1000000` | No | Maximum number of files accepted by backup-archive restore limits. |
| `server.restore.max_path_length` | `int` | `4096` | No | Maximum path length accepted by backup-archive restore limits. |

### `server.scheduler`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.scheduler.catch_up_window` | `string` | `"1h"` | No | Maximum missed-run interval in which scheduled task execution performs catch-up work. |
| `server.scheduler.tasks` | `map[string]config.ScheduledTask` | `{"backup_daily":{"Enabled":true,"Schedule":"0 2 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"backup_hourly":{"Enabled":false,"Schedule":"@hourly","RetryOnFail":false,"RetryDelay":"","Timeout":""},"blocklist_update":{"Enabled":true,"Schedule":"0 4 * * *","RetryOnFail":true,"RetryDelay":"1h","Timeout":""},"breach_notification_worker":{"Enabled":true,"Schedule":"*/1 * * * *","RetryOnFail":true,"RetryDelay":"5m","Timeout":""},"cluster_heartbeat":{"Enabled":true,"Schedule":"@every 30s","RetryOnFail":false,"RetryDelay":"","Timeout":""},"cve_update":{"Enabled":true,"Schedule":"0 5 * * *","RetryOnFail":true,"RetryDelay":"5m","Timeout":"1h"},"geoip_update":{"Enabled":true,"Schedule":"0 3 * * 0","RetryOnFail":true,"RetryDelay":"5m","Timeout":"1h"},"healthcheck_self":{"Enabled":true,"Schedule":"@every 5m","RetryOnFail":false,"RetryDelay":"","Timeout":""},"i2p_health":{"Enabled":true,"Schedule":"@every 10m","RetryOnFail":false,"RetryDelay":"","Timeout":""},"ip_block_cleanup":{"Enabled":true,"Schedule":"@every 1m","RetryOnFail":false,"RetryDelay":"","Timeout":""},"keyserver_retry":{"Enabled":true,"Schedule":"@every 15m","RetryOnFail":false,"RetryDelay":"","Timeout":""},"learned_origins_cleanup":{"Enabled":true,"Schedule":"0 3 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"log_rotation":{"Enabled":true,"Schedule":"0 0 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"privacy_request_cleanup":{"Enabled":true,"Schedule":"45 3 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"privacy_request_worker":{"Enabled":true,"Schedule":"*/1 * * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"public_ip_refresh":{"Enabled":true,"Schedule":"@every 12h","RetryOnFail":false,"RetryDelay":"","Timeout":""},"saml_cert_rotation":{"Enabled":true,"Schedule":"30 3 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"security_cleanup":{"Enabled":true,"Schedule":"30 3 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"session_cleanup":{"Enabled":true,"Schedule":"*/15 * * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"ssl_renewal":{"Enabled":true,"Schedule":"0 3 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"token_cleanup":{"Enabled":true,"Schedule":"*/15 * * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"tor_health":{"Enabled":true,"Schedule":"@every 10m","RetryOnFail":false,"RetryDelay":"","Timeout":""},"update_check":{"Enabled":true,"Schedule":"0 6 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""}}` | No | Sets the tasks for scheduled task execution. |
| `server.scheduler.tasks.{key}.enabled` | `bool` | `false` | No | Whether this scheduled task runs. |
| `server.scheduler.tasks.{key}.retry_delay` | `string` | `""` | No | Delay before retrying a failed run of this scheduled task. |
| `server.scheduler.tasks.{key}.retry_on_fail` | `bool` | `false` | No | Whether a failed run of this scheduled task is retried. |
| `server.scheduler.tasks.{key}.schedule` | `string` | `""` | No | Cron schedule that determines when this task runs. |
| `server.scheduler.tasks.{key}.timeout` | `string` | `""` | No | Maximum time allowed for one run of this scheduled task. |
| `server.scheduler.timezone` | `string` | `"America/New_York"` | No | Timezone used to evaluate scheduled task execution schedules. |

### `server.security`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.security.account_lockout.hard_lock_attempts` | `int` | `10` | No | Failed attempts required before account lockout thresholds applies a hard lock. |
| `server.security.account_lockout.hard_lock_duration` | `string` | `"1h"` | No | Duration of a hard lock applied by account lockout thresholds. |
| `server.security.account_lockout.hard_lock_window` | `string` | `"1h"` | No | Interval in which account lockout thresholds counts attempts toward a hard lock. |
| `server.security.account_lockout.permanent_lock_attempts` | `int` | `15` | No | Failed attempts required before account lockout thresholds applies a permanent lock. |
| `server.security.account_lockout.permanent_lock_window` | `string` | `"24h"` | No | Interval in which account lockout thresholds counts attempts toward a permanent lock. |
| `server.security.account_lockout.soft_lock_attempts` | `int` | `5` | No | Failed attempts required before account lockout thresholds applies a soft lock. |
| `server.security.account_lockout.soft_lock_duration` | `string` | `"15m"` | No | Duration of a soft lock applied by account lockout thresholds. |
| `server.security.account_lockout.soft_lock_window` | `string` | `"15m"` | No | Interval in which account lockout thresholds counts attempts toward a soft lock. |
| `server.security.allowlist` | `[]config.SecurityAllowlistEntry` | `[]` | No | Sets the trusted address list for the trusted IP allowlist. |
| `server.security.allowlist[].cidr` | `string` | `""` | No | IP network range matched by this trusted IP range. |
| `server.security.allowlist[].description` | `string` | `""` | No | Operator note shown for this trusted IP range. |
| `server.security.blocklist` | `[]string` | `[]` | No | Sets the blocklist for server security policy. |
| `server.security.blocklists.action` | `string` | `"reject"` | No | Whether a blocked IP or domain request is rejected with a response or silently dropped. |
| `server.security.blocklists.auto_update` | `bool` | `true` | No | Whether IP and domain blocklist enforcement refreshes downloaded blocklist sources on schedule. |
| `server.security.blocklists.enabled` | `bool` | `true` | No | Whether IP and domain blocklist enforcement is enabled. |
| `server.security.blocklists.extra_sources` | `[]config.BlocklistSource` | `[]` | No | Additional operator-managed sources loaded by IP and domain blocklist enforcement. |
| `server.security.blocklists.extra_sources[].enabled` | `bool` | `false` | No | Whether this blocklist source participates in request checks. |
| `server.security.blocklists.extra_sources[].format` | `string` | `""` | No | Line syntax parsed for entries downloaded from this blocklist source. |
| `server.security.blocklists.extra_sources[].id` | `string` | `""` | No | Stable identifier used to manage this blocklist source. |
| `server.security.blocklists.extra_sources[].type` | `string` | `""` | No | Whether this source contains IP addresses or domain names. |
| `server.security.blocklists.extra_sources[].url` | `string` | `""` | No | URL downloaded to refresh this blocklist source. |
| `server.security.blocklists.log_blocked` | `bool` | `true` | No | Whether IP and domain blocklist enforcement records requests rejected by blocklists. |
| `server.security.blocklists.reject_message` | `string` | `""` | No | Optional public message returned when a blocklist match is rejected. |
| `server.security.ip_blocks.enabled` | `bool` | `true` | No | Whether automatic IP blocking and escalation is enabled. |
| `server.security.ip_blocks.escalation` | `bool` | `true` | No | Progression used by automatic IP blocking and escalation to extend repeat-offender blocks. |
| `server.security.ip_blocks.first_duration` | `string` | `"1h"` | No | Initial blocking duration applied by automatic IP blocking and escalation. |
| `server.security.ip_blocks.history_retention_days` | `int` | `90` | No | Number of days automatic IP blocking and escalation retains IP-block history. |
| `server.security.ip_blocks.max_duration` | `string` | `"168h"` | No | Maximum blocking duration applied by automatic IP blocking and escalation. |
| `server.security.password.history_count` | `int` | `0` | No | Number of previous passwords password policy enforcement rejects when checking reuse. |
| `server.security.password.max_age_days` | `int` | `0` | No | Maximum age in days before password policy enforcement requires a change. |
| `server.security.password.min_length` | `int` | `8` | No | Minimum password length required by password policy enforcement. |
| `server.security.password.require_lowercase` | `bool` | `false` | No | Whether password policy enforcement requires a lowercase letter. |
| `server.security.password.require_number` | `bool` | `false` | No | Whether password policy enforcement requires a number. |
| `server.security.password.require_special` | `bool` | `false` | No | Whether password policy enforcement requires a special character. |
| `server.security.password.require_uppercase` | `bool` | `false` | No | Whether password policy enforcement requires an uppercase letter. |
| `server.security.reports.retention_days` | `int` | `365` | No | Number of days security-report retention retains notification history. |

### `server.seo`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.seo.author` | `string` | `""` | No | Sets the author for search and social metadata. |
| `server.seo.canonical` | `string` | `""` | No | Canonical URL published by search and social metadata. |
| `server.seo.keywords` | `[]string` | `[]` | No | Keywords published by search and social metadata for search engines. |
| `server.seo.meta_tags` | `map[string]string` | `null` | No | Additional metadata entries published by search and social metadata. |
| `server.seo.noindex` | `bool` | `false` | No | Whether search and social metadata asks search engines not to index the site. |
| `server.seo.og_image` | `string` | `""` | No | Image URL used by search and social metadata in Open Graph previews. |
| `server.seo.opengraph.enabled` | `bool` | `true` | No | Whether Open Graph metadata is enabled. |
| `server.seo.opengraph.site_name` | `string` | `""` | No | Site name published by Open Graph metadata in social previews. |
| `server.seo.opengraph.type` | `string` | `"website"` | No | Selects the protocol or entry type for Open Graph metadata. |
| `server.seo.title_separator` | `string` | `" - "` | No | Separator between page titles and the site name in search and social metadata. |
| `server.seo.twitter.card` | `string` | `"summary_large_image"` | No | Twitter card layout selected by Twitter card metadata. |
| `server.seo.twitter.creator` | `string` | `""` | No | Creator handle published by Twitter card metadata in Twitter cards. |
| `server.seo.twitter.enabled` | `bool` | `true` | No | Whether Twitter card metadata is enabled. |
| `server.seo.twitter_handle` | `string` | `""` | No | Site account handle published by search and social metadata. |

### `server.session`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.session.admin.cookie_name` | `string` | `"admin_session"` | No | Cookie name used by administrator session cookies and lifetime. |
| `server.session.admin.idle_timeout` | `string` | `"24h"` | No | Maximum idle connection duration for administrator session cookies and lifetime. |
| `server.session.admin.max_age` | `string` | `"30d"` | No | Maximum age of records accepted by administrator session cookies and lifetime. |
| `server.session.extend_on_activity` | `bool` | `true` | No | Whether browser session security extends the session after user activity. |
| `server.session.http_only` | `bool` | `true` | No | Whether the cookie used by browser session security is inaccessible to JavaScript. |
| `server.session.same_site` | `string` | `"strict"` | No | SameSite policy applied to the cookie used by browser session security. |
| `server.session.secure` | `string` | `"auto"` | No | Whether the cookie used by browser session security is restricted to HTTPS. |
| `server.session.user.cookie_name` | `string` | `"user_session"` | No | Cookie name used by user session cookies and lifetime. |
| `server.session.user.idle_timeout` | `string` | `"24h"` | No | Maximum idle connection duration for user session cookies and lifetime. |
| `server.session.user.max_age` | `string` | `"7d"` | No | Maximum age of records accepted by user session cookies and lifetime. |

### `server.ssl`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.ssl.cert` | `string` | `""` | Yes | Certificate file used by the HTTPS listener. |
| `server.ssl.enabled` | `bool` | `false` | Yes | Enables the HTTPS listener. |
| `server.ssl.key` | `string` | `""` | Yes | Private key file used by the HTTPS listener. |
| `server.ssl.letsencrypt.challenge` | `string` | `"http-01"` | No | Challenge accepts http-01, tls-alpn-01, or dns-01. |
| `server.ssl.letsencrypt.dns_credentials` | `map[string]string` | `{}` | No | DNS API credential used by Let’s Encrypt certificate management; keep it in `secrets.yml`. |
| `server.ssl.letsencrypt.dns_provider` | `string` | `""` | No | DNS provider used by Let’s Encrypt certificate management for challenge validation. |
| `server.ssl.letsencrypt.domains` | `[]string` | `null` | No | Hostnames for which Let’s Encrypt certificate management requests certificates. |
| `server.ssl.letsencrypt.email` | `string` | `"admin@9bcbefb03c6a"` | No | Contact address used for Let’s Encrypt certificate management certificate requests. |
| `server.ssl.letsencrypt.enabled` | `bool` | `false` | No | Whether Let’s Encrypt certificate management is enabled. |
| `server.ssl.letsencrypt.staging` | `bool` | `false` | No | Whether Let’s Encrypt certificate management uses the certificate authority staging environment. |
| `server.ssl.min_version` | `string` | `"TLS1.2"` | Yes | Minimum TLS protocol version accepted by the HTTPS listener. |

### `server.tor`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.tor.allow_user_preference` | `bool` | `true` | No | Whether users can choose whether to use the Tor hidden service. |
| `server.tor.bandwidth_burst` | `string` | `"2 MB"` | No | Short-term bandwidth burst limit for the Tor hidden service. |
| `server.tor.bandwidth_rate` | `string` | `"1 MB"` | No | Sustained bandwidth limit for the Tor hidden service. |
| `server.tor.binary` | `string` | `""` | No | Executable path used to start the Tor hidden service. |
| `server.tor.bootstrap_timeout` | `int` | `180` | No | Maximum startup time allowed for the Tor hidden service. |
| `server.tor.circuit_timeout` | `int` | `60` | No | Maximum circuit setup time allowed for the Tor hidden service. |
| `server.tor.close_circuit_on_stream_limit` | `bool` | `true` | No | Whether the Tor hidden service closes a circuit after its stream limit is reached. |
| `server.tor.contact_email` | `string` | `""` | No | Contact address published by the Tor hidden service. |
| `server.tor.expose` | `bool` | `false` | No | Whether the Tor hidden service publishes its overlay address through autodiscovery. |
| `server.tor.max_circuits` | `int` | `32` | No | Maximum simultaneous circuits opened by the Tor hidden service. |
| `server.tor.max_monthly_bandwidth` | `string` | `"100 GB"` | No | Monthly bandwidth ceiling for the Tor hidden service. |
| `server.tor.max_streams_per_circuit` | `int` | `100` | No | Maximum concurrent streams allowed on one the Tor hidden service circuit. |
| `server.tor.num_intro_points` | `int` | `3` | No | Number of introduction points advertised by the Tor hidden service. |
| `server.tor.safe_logging` | `bool` | `true` | No | Whether the Tor hidden service redacts identifying values from its logs. |
| `server.tor.startup_timeout` | `int` | `60` | No | Maximum time allowed for the Tor hidden service to become ready. |
| `server.tor.use_network` | `bool` | `false` | No | Whether the Tor hidden service connects to the Tor network. |
| `server.tor.virtual_port` | `int` | `80` | No | Virtual service port advertised by the Tor hidden service. |

### `server.tracking`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.tracking.id` | `string` | `""` | No | Stable identifier used by a site-verification tracking tag. |
| `server.tracking.type` | `string` | `"none"` | No | Selects the protocol or entry type for a site-verification tracking tag. |
| `server.tracking.url` | `string` | `""` | No | URL used by a site-verification tracking tag. |

### `server.trusted_proxies`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.trusted_proxies.additional` | `[]string` | `null` | No | Additional proxy addresses trusted by trusted-proxy client address handling. |
| `server.trusted_proxies.client_ip_header` | `string` | `"auto"` | No | Request header from which trusted-proxy client address handling reads the client IP address. |

### `server.update`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.update.agent_min_version` | `string` | `""` | No | Minimum compatible version required for an agent by release update policy. |
| `server.update.auto_install` | `bool` | `false` | No | Whether release update policy installs eligible updates automatically. |
| `server.update.branch` | `string` | `"stable"` | No | Release branch checked by release update policy. |
| `server.update.cli_min_version` | `string` | `""` | No | Minimum compatible version required for the CLI by release update policy. |
| `server.update.defer_days` | `int` | `0` | No | Number of days release update policy waits before installing an update. |

### `server.user`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.user` | `string` | `"auto"` | No | Operating-system user used when the server drops privileges. |

### `server.users`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.users.auth.allow_2fa` | `bool` | `true` | No | Whether user authentication policy allows 2fa. |
| `server.users.auth.password_min_length` | `int` | `[configured; value redacted]` | No | Minimum password length required by user authentication policy. |
| `server.users.auth.password_require_number` | `bool` | `false` | No | Sets the password require number for user authentication policy. |
| `server.users.auth.password_require_special` | `bool` | `false` | No | Sets the password require special for user authentication policy. |
| `server.users.auth.password_require_uppercase` | `bool` | `false` | No | Sets the password require uppercase for user authentication policy. |
| `server.users.auth.require_2fa` | `bool` | `false` | No | Whether user authentication policy requires 2fa. |
| `server.users.enabled` | `bool` | `true` | No | Whether user accounts is enabled. |
| `server.users.password_reset_ttl` | `string` | `"1h"` | No | Lifetime of one-time password-reset links; must be a positive Go duration. |
| `server.users.registration.allowed_domains` | `[]string` | `null` | No | Email domains permitted by new account registration. |
| `server.users.registration.blocked_domains` | `[]string` | `null` | No | Email domains denied by new account registration. |
| `server.users.registration.invite_expiration` | `string` | `"7d"` | No | How long an invitation remains valid before new account registration expires it. |
| `server.users.registration.mode` | `string` | `"open"` | No | Whether registration is open, invite-only, or disabled. |
| `server.users.registration.require_email_verification` | `bool` | `true` | No | Whether new accounts must verify their email address before activation. |
| `server.users.roles.available` | `[]string` | `["admin","moderator","user"]` | No | Sets the availability for user role assignment. |
| `server.users.roles.default` | `string` | `"user"` | No | Value used by user role assignment when no more specific choice is supplied. |
| `server.users.roles.permissions` | `map[string][]string` | `{}` | No | Permission set granted by user role assignment. |

### `test`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `test.chunk_size` | `int` | `524288` | No | Data chunk size in bytes |
| `test.default_duration` | `int` | `10` | No | Default test duration in seconds |
| `test.max_concurrent` | `int` | `3` | No | Max concurrent tests per IP |
| `test.max_threads` | `int` | `16` | No | Max threads for multi-threaded tests |
| `test.min_interval` | `int` | `5` | No | Minimum seconds between tests |
| `test.results_retention` | `int` | `30` | No | Days to keep test results (0=unlimited) |
| `test.timeout` | `int` | `60` | No | Test timeout in seconds |

### `web`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `web.announcements.enabled` | `bool` | `true` | No | Whether public announcements is enabled. |
| `web.announcements.messages` | `[]config.WebAnnouncement` | `[]` | No | Announcement entries displayed by public announcements. |
| `web.announcements.messages[].dismissible` | `bool` | `false` | No | Whether visitors can dismiss this announcement. |
| `web.announcements.messages[].end` | `string` | `""` | No | Date and time after which this announcement is hidden. |
| `web.announcements.messages[].id` | `string` | `""` | No | Stable identifier used to dismiss this announcement. |
| `web.announcements.messages[].message` | `string` | `""` | No | Announcement text displayed to visitors. |
| `web.announcements.messages[].start` | `string` | `""` | No | First date and time when this announcement is shown. |
| `web.announcements.messages[].title` | `string` | `""` | No | Short title displayed with this announcement. |
| `web.announcements.messages[].type` | `string` | `""` | No | Visual severity style used for this announcement. |
| `web.cors` | `string` | `"*"` | No | Sets the cors for browser cross-origin requests. |
| `web.csp.reports_sample_rate` | `int` | `100` | No | Fraction of policy violations sampled for reporting by Content Security Policy reporting. |
| `web.llms.custom_sections` | `[]config.LLMSCustomSection` | `[]` | No | Sets the custom sections for generated LLM guidance. |
| `web.llms.custom_sections[].content` | `string` | `""` | No | Markdown content included in this custom LLM-guidance section. |
| `web.llms.custom_sections[].title` | `string` | `""` | No | Heading for this custom section in generated LLM guidance. |
| `web.llms.include_endpoints` | `bool` | `true` | No | Sets the include endpoints for generated LLM guidance. |
| `web.llms.include_schemas` | `bool` | `false` | No | Sets the include schemas for generated LLM guidance. |
| `web.reports.rate_limit_per_ip_burst` | `int` | `10` | No | Sets the rate limit per ip burst for public report submission limits. |
| `web.reports.rate_limit_per_minute` | `int` | `60` | No | Sets the rate limit per minute for public report submission limits. |
| `web.robots.allow` | `[]string` | `null` | No | Paths or agents explicitly permitted by crawler access rules. |
| `web.robots.deny` | `[]string` | `null` | No | Paths or agents explicitly blocked by crawler access rules. |
| `web.security.expires` | `string` | `"1y"` | No | Cache lifetime for metadata published by security disclosure metadata. |
| `web.security.keyservers` | `[]string` | `null` | No | OpenPGP keyserver URLs published by security disclosure metadata. |
| `web.security.policy` | `string` | `""` | No | Shared disclosure-policy Markdown. Empty or whitespace-only values use the built-in default; configured Markdown is edited at `/server/{admin_path}/security/policy`. |
| `web.security.report_url` | `string` | `"https://github.com/webappsgo/casspeed/security/advisories/new"` | No | URL receiving Content Security Policy reports. |
| `web.ui.accent` | `string` | `""` | No | Accent color applied by the public interface theme. |
| `web.ui.theme` | `string` | `"dark"` | No | Color theme selected for the public interface theme. |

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

## Environment-variable details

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

I2P is opt-in outside containers and defaults on inside containers. Set `server.i2p.enabled` or `I2P_ENABLED` to control it. When enabled, the server prefers a dedicated `i2pd` process and falls back to the configured SAM bridge when no binary is available.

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

`server.auth` configures external identity providers. The family-level `enabled` switch and each provider's `enabled` switch must both be true for its provider to be offered; all families and provider lists are disabled or empty in the example. Provider client secrets, LDAP bind passwords, and SAML private keys are stored encrypted in `secrets.yml`, not in the provider's `server.yml` entry. An enabled SAML provider without a configured keypair gets one generated on first initialization and reuses it; its cached service instance is invalidated when the configuration changes and rebuilt on the next request. OIDC requires HTTPS plus PKCE, state, and nonce validation; browser and native API flows keep state and verifier data in short-lived server transactions. LDAP requires LDAPS or StartTLS; plaintext is limited to loopback testing. SAML uses the maintained `github.com/supatype/saml` fork selected for the Go advisory fix recorded in [the project IDEA.md](https://github.com/webappsgo/casspeed/blob/main/IDEA.md). Automatically generated SAML certificates are checked daily and rotated when they expire within 30 days or within 10% of their configured lifetime when that period is shorter. Rotation first stores the next private key in encrypted `secrets.yml`, then stores `sp_certificate_pem_next` and the UTC `sp_promote_at` timestamp in shared configuration. Metadata publishes both certificates for seven days while signatures use the current key; the next key and certificate are then promoted in order and staged fields are cleared. Startup and the daily task recover interrupted stages. An IdP that pins SP metadata must receive updated metadata during the overlap. Provider management, OIDC/LDAP/SAML login, external-account username confirmation, and SAML single logout are implemented.

`server.session.admin` and `server.session.user` set the cookie name, absolute maximum age, and idle timeout for each session type. Durations accept Go duration units and day suffixes such as `30d`. `extend_on_activity` refreshes the idle expiry on requests; `secure` accepts `auto`, `true`, or `false`; `http_only` controls the HttpOnly cookie attribute; and `same_site` accepts `strict`, `lax`, or `none`. Defaults are 30 days for administrator max age, 7 days for user max age, and 24 hours for both idle timeouts.

When a browser session expires or is revoked, protected pages return to sign-in with a validated same-site return path and show a blocking re-login prompt. Same-origin API requests authenticated by an expired browser-session cookie return `401` with `X-Session-Expired: true`; Bearer-token failures do not use this header.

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

`server.maintenance.self_healing.retry_interval` controls the interval between database and required filesystem health retries (default `30s`). Health checks committed write probes for the user, server, and scheduler databases and checks the configured config, data, and log directories with private temporary write probes. Critical direct database write failures also enter maintenance. `max_attempts: 0` retries without a limit; a positive value stops retries after that many failures. Invalid retry values use the defaults. A database startup failure still starts a restricted listener with health and maintenance guidance. When a database write probe fails, required filesystem access fails, or the data volume is full, health changes to `maintenance`; non-read HTTP requests receive `503 Service Unavailable` with `Retry-After`, `X-Maintenance-Mode`, and `X-Maintenance-Reason` headers. Reads continue only when the database or configured cache can serve them; health and the restricted maintenance page remain available without either. Recovery verifies committed database writes and required filesystem access before writes are re-enabled. The customizable `maintenance_entered`, `self_healing_exhausted`, and `maintenance_recovered` emails go only to `contact.admin.email`, need no database, and use embedded defaults when no custom template exists. Entry and recovery email delivery are controlled by `maintenance.notify.on_enter` and `maintenance.notify.on_exit`; exhaustion sends one operator email when an address and SMTP are configured. Maintenance emails do not use the administrator notification pipeline or a fallback recipient. Custom templates are stored under `{config_dir}/template/email/`. When disk usage reaches the configured `disk_threshold` (default 90%), cleanup runs at most once per hour: it removes rotated logs older than `log_retention_days`, regular files older than 24 hours under the service-owned `data/tmp` directory, and backups beyond the configured backup retention policy. Active logs and symlinks are preserved. The maintenance page at `/server/{admin_path}/maintenance` shows only health diagnostics and recovery guidance without authentication only while the application database is unavailable; otherwise it requires the normal administrator session. The page is read-only: recovery proceeds through self-healing or the CLI, not a dashboard toggle.

`server.restore` limits are stored in the configuration source that supplies them. `max_archive_size` defaults to `20GB`, `max_expanded_size` to `50GB`, `max_files` to `1000000`, and `max_path_length` to `4096` bytes. Size values accept a positive byte count or a `KB`, `MB`, `GB`, or `TB` suffix. Zero, negative, malformed, or overflowing values are replaced with defaults and logged. CLI and server backup verification and restore use these limits.

## Scheduler

The built-in scheduler starts with the server and stores task state and run history in `server.db`. `server.scheduler.timezone` selects an IANA timezone (default `America/New_York`), and `server.scheduler.catch_up_window` sets how late a persisted run may be and still run after startup (default `1h`). Each entry under `server.scheduler.tasks` can set `schedule`, `enabled`, `retry_on_fail`, `retry_delay`, and `timeout`. Schedules accept five-field cron expressions and aliases such as `@hourly`, `@daily`, `@weekly`, and `@monthly`, plus `@every` intervals of at least ten seconds. The admin Scheduler page shows registered jobs and run history.

The daily `ssl_renewal` task also checks all configured and discovered certificates. It emits one notification per certificate fingerprint at each 30-, 14-, 7-, 3-, and 1-day rung, and prunes reminder state for certificates no longer discovered. Only the urgent 7-, 3-, and 1-day rungs can send email, controlled by `server.notifications.ssl_expiring`, `server.notifications.ssl_expiring_days`, and each administrator's notification preferences. Failed email sends are reported and are not queued or retried. The dashboard displays the urgent banner to administrators with the WebUI event enabled.

The current built-in task IDs include `session_cleanup`, `token_cleanup`, `privacy_request_worker`, `breach_notification_worker`, `webhook_delivery_worker`, `privacy_request_cleanup`, `public_ip_refresh`, `log_rotation`, `ip_block_cleanup`, `security_cleanup`, `keyserver_retry`, `update_check`, `backup_daily`, `backup_hourly`, `blocklist_update`, `geoip_update`, `cve_update`, `ssl_renewal`, `health_probe`, `healthcheck_self`, and `saml_cert_rotation`. Daily full backups run at 02:00. Hourly incremental backups are disabled by default and run at the top of each hour when enabled. In system mode, an unwritable configured backup directory is reported once during startup and the same diagnostic is attached to later daily/hourly backup failures; the configured directory is never silently changed. Health probe results refresh every 30 seconds; `healthcheck_self` reports the cached health state every five minutes. `tor_health` is registered when Tor is available, and `i2p_health` only when I2P is enabled. Privacy, breach, and webhook delivery workers run every minute; cleanup runs daily at 03:45. Task activity is written to the server log. On a shared database, global tasks use one cluster lease, while local tasks such as backups use node-specific scheduler rows. Cluster heartbeat and the internal `cluster_update_rollout` task are registered only with a shared cluster database; the rollout poller hands one node at a time the desired release and waits for a healthy heartbeat at that version before assigning the next node.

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

## Configuration section overview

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

The client keeps its separate, user-owned `cli.yml` under the user's configuration directory; it is not a server configuration file. Its server selection, cluster failover, and token persistence rules are documented in the [CLI guide](cli.md). Server settings changed through `casspeed-cli --admin server config set` are sent to the authenticated server API and saved by the server's configuration path.

The server writes node-specific values to `server.yml`, area settings such as branding to `server.d/`, and credentials to `secrets.yml`. Environment variables for database and cache connection URLs seed configuration on first run; later starts use the saved values. Do not put credentials into `server.yml` when the application can keep them in `secrets.yml`.

User configuration belongs under `server.users`. Registration mode is `open` or `private`; private mode blocks public self-registration while preserving administrator invitation and direct-creation flows. Allowed and blocked email-domain lists are checked during registration. `roles.available` is the allowlist for account and invite roles; `roles.default` applies to new self-registrations. The permissions map associates configured role names with their regular-user permissions and never grants Server Admin access. The `auth` section controls password complexity and whether users may enable two-factor authentication. If verification is required but SMTP is not configured, the app treats addresses as verified and does not send email.

External identity settings live in `server.auth.oidc`, `server.auth.ldap`, and `server.auth.saml`. A family-level `enabled` flag and each provider's `enabled` flag must both be true before its sign-in option is offered. OIDC providers define issuer/discovery URL, client ID and scopes, claim mapping, username resolution, group-to-role mapping, PKCE/state/nonce requirements, clock skew, and token/session behavior. LDAP providers define a TLS-protected server URL, bind and search DNs, user/group filters, attribute mapping, connection timeouts, pool limits, failover servers, and nested-group behavior. SAML providers define IdP metadata, SP entity ID and ACS URL, attribute/role mapping, NameID format, signing/logout behavior, and certificate settings. The `client_secret`, `bind_password`, `sp_private_key_pem`, and staged `sp_private_key_pem_next` values are encrypted in `secrets.yml`; certificate PEM values are public shared configuration. Never place private keys in `server.yml`. See [Integrations](integrations.md) for provider setup and login behavior.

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

Other `server` settings include contact recipients and webhooks, DPO details, contact-form CAPTCHA and abuse controls, SSL certificates and Let's Encrypt, scheduler tasks and timezone, and rate limits. The required cookie signing-key rotation task runs daily at 03:20 and accepts a schedule override at `server.scheduler.cookie_key_rotation.schedule`; it cannot be disabled. Branding and SEO settings live in the merged configuration. A security PGP public key is served at `/.well-known/pgp-key.asc` while a keypair exists. Do not put secrets in public documentation or expose them through public configuration APIs.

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
