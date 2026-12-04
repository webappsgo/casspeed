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

A missing or `null` value does not override a lower layer. An empty string, list, or map also acts as unset unless that setting explicitly assigns a meaning to empty. For CasSpeed, `server.port: ""` requests a random port in the 64xxx range, while `web.cors: ""` disables CORS. Empty `server.branding.content.footer` produces no custom footer block. Invalid values fall through to the next lower layer and produce one warning naming the source file, YAML line, and dotted key; the configured value is never included. Unknown keys are ignored with one source-aware warning. A malformed file is skipped at startup; during reload, the last known-good copy remains active. Invalid members of a list or map are omitted or defaulted while valid siblings remain active. Malformed `server.token` and unusable `server.yml`/`secrets.yml` permissions are startup errors.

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

The database is authoritative after the initial seed. A local copy of a shared key in `server.yml` or a hand-written drop-in is shadowed by `cluster.yml`; editing that copy has no effect. Change shared settings through the admin panel, CLI, or API. A hand-edited `cluster.yml` is overwritten at the next sync. If the database is unavailable, the node uses its last generated file in read-only degraded mode and refuses shared-setting writes.

## Upgrading

On upgrade, the legacy `yaml.d/` directory is renamed to `server.d/` once. Recognized legacy keys are renamed in place in the file that contains them, after creating a byte-for-byte `.bak` copy. A canonical destination already present takes precedence; lower-priority legacy source keys remain untouched when a higher-priority file defines that destination. Unknown legacy keys are warned about and retained. Credentials found in other config files are moved to `secrets.yml` after a backup; DNS credentials remain encrypted there.

## Reference

This reference contains all 520 YAML-tagged configuration fields, including provider entry fields. Defaults are from `config.Default()` and the AI.md runtime rules; credentials are redacted. A blank or `null` value can inherit from a lower-precedence source as described above. Restart means the change applies only after a server restart.

The public `.well-known` configuration inventory is empty for CasSpeed. The public health aliases are `server.healthz.root.enabled` (maps `/healthz` directly to `/server/healthz`) and the versioned API health route under `/api/{api_version}/server/healthz`.

### `cli`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `cli.binary_download.dir` | `string` | `""` | No | Controls the configured cli binary download dir value. |
| `cli.binary_download.require_auth` | `bool` | `false` | No | Controls the configured cli binary download require auth value. |

### `data`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `data.cve.api_key` | `string` | `""` | No | Controls the configured data cve api key value. |
| `data.cve.filter_by_cpe` | `bool` | `false` | No | Controls the configured data cve filter by cpe value. |
| `data.cve.source` | `string` | `"https://services.nvd.nist.gov/rest/json/cves/2.0"` | No | Controls the configured data cve source value. |
| `data.trivy.enabled` | `bool` | `false` | No | Controls the configured data trivy enabled value. |
| `data.trivy.source` | `string` | `"ghcr.io/aquasecurity/trivy-db:2"` | No | Controls the configured data trivy source value. |

### `lang`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `lang` | `string` | `""` | No | Controls the configured lang value. |

### `output`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `output.color` | `string` | `"auto"` | No | Controls the configured output color value. |
| `output.emoji` | `*bool` | `null` | No | Controls the configured output emoji value. |

### `server.address`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.address` | `string` | `"[::]"` | Yes | Address on which the HTTP listener binds. |

### `server.admin`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.admin.email` | `string` | `"admin@9bcbefb03c6a"` | No | Controls the configured server admin email value. |

### `server.admin_path`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.admin_path` | `string` | `"administration"` | No | URL path segment for the server administration panel. |

### `server.api_version`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.api_version` | `string` | `"v1"` | No | Controls the configured server api version value. |

### `server.auth`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.auth.ldap.enabled` | `bool` | `false` | No | Controls the configured server auth ldap enabled value. |
| `server.auth.ldap.providers` | `[]config.LDAPProviderConfig` | `null` | No | LDAP identity-provider entries; a family and provider must both be enabled. |
| `server.auth.ldap.providers[].admin_groups` | `[]string` | `null` | No | Controls the configured server auth ldap providers entries admin groups value. |
| `server.auth.ldap.providers[].attributes` | `map[string]string` | `null` | No | Controls the configured server auth ldap providers entries attributes value. |
| `server.auth.ldap.providers[].auto_register` | `bool` | `false` | No | Controls the configured server auth ldap providers entries auto register value. |
| `server.auth.ldap.providers[].base_dn` | `string` | `""` | No | Controls the configured server auth ldap providers entries base dn value. |
| `server.auth.ldap.providers[].bind_dn` | `string` | `""` | No | Controls the configured server auth ldap providers entries bind dn value. |
| `server.auth.ldap.providers[].bind_failure_backoff` | `string` | `""` | No | Controls the configured server auth ldap providers entries bind failure backoff value. |
| `server.auth.ldap.providers[].connect_timeout` | `string` | `""` | No | Controls the configured server auth ldap providers entries connect timeout value. |
| `server.auth.ldap.providers[].display_name` | `string` | `""` | No | Controls the configured server auth ldap providers entries display name value. |
| `server.auth.ldap.providers[].enabled` | `bool` | `false` | No | Controls the configured server auth ldap providers entries enabled value. |
| `server.auth.ldap.providers[].failover_servers` | `[]string` | `null` | No | Controls the configured server auth ldap providers entries failover servers value. |
| `server.auth.ldap.providers[].follow_referrals` | `bool` | `false` | No | Controls the configured server auth ldap providers entries follow referrals value. |
| `server.auth.ldap.providers[].group_base_dn` | `string` | `""` | No | Controls the configured server auth ldap providers entries group base dn value. |
| `server.auth.ldap.providers[].group_filter` | `string` | `""` | No | Controls the configured server auth ldap providers entries group filter value. |
| `server.auth.ldap.providers[].name` | `string` | `""` | No | Controls the configured server auth ldap providers entries name value. |
| `server.auth.ldap.providers[].nested_groups` | `bool` | `false` | No | Controls the configured server auth ldap providers entries nested groups value. |
| `server.auth.ldap.providers[].page_size` | `int` | `0` | No | Controls the configured server auth ldap providers entries page size value. |
| `server.auth.ldap.providers[].pool.max_conns` | `int` | `0` | No | Controls the configured server auth ldap providers entries pool max conns value. |
| `server.auth.ldap.providers[].pool.max_idle` | `int` | `0` | No | Controls the configured server auth ldap providers entries pool max idle value. |
| `server.auth.ldap.providers[].pool.reconnect` | `bool` | `false` | No | Controls the configured server auth ldap providers entries pool reconnect value. |
| `server.auth.ldap.providers[].request_timeout` | `string` | `""` | No | Controls the configured server auth ldap providers entries request timeout value. |
| `server.auth.ldap.providers[].role_mapping` | `map[string][]string` | `null` | No | Controls the configured server auth ldap providers entries role mapping value. |
| `server.auth.ldap.providers[].server` | `string` | `""` | No | Controls the configured server auth ldap providers entries server value. |
| `server.auth.ldap.providers[].tls_mode` | `string` | `""` | No | Controls the configured server auth ldap providers entries tls mode value. |
| `server.auth.ldap.providers[].tls_verify` | `bool` | `false` | No | Controls the configured server auth ldap providers entries tls verify value. |
| `server.auth.ldap.providers[].user_filter` | `string` | `""` | No | Controls the configured server auth ldap providers entries user filter value. |
| `server.auth.ldap.providers[].username_resolution.allow_custom_on_first_login` | `bool` | `false` | No | Controls the configured server auth ldap providers entries username resolution allow custom on first login value. |
| `server.auth.ldap.providers[].username_resolution.mode` | `string` | `""` | No | Controls the configured server auth ldap providers entries username resolution mode value. |
| `server.auth.oidc.enabled` | `bool` | `false` | No | Controls the configured server auth oidc enabled value. |
| `server.auth.oidc.providers` | `[]config.OIDCProviderConfig` | `null` | No | OIDC identity-provider entries; a family and provider must both be enabled. |
| `server.auth.oidc.providers[].admin_groups` | `[]string` | `null` | No | Controls the configured server auth oidc providers entries admin groups value. |
| `server.auth.oidc.providers[].auto_register` | `bool` | `false` | No | Controls the configured server auth oidc providers entries auto register value. |
| `server.auth.oidc.providers[].backchannel_logout` | `bool` | `false` | No | Controls the configured server auth oidc providers entries backchannel logout value. |
| `server.auth.oidc.providers[].claims_mapping` | `map[string]string` | `null` | No | Controls the configured server auth oidc providers entries claims mapping value. |
| `server.auth.oidc.providers[].client_id` | `string` | `""` | No | Controls the configured server auth oidc providers entries client id value. |
| `server.auth.oidc.providers[].clock_skew` | `string` | `""` | No | Controls the configured server auth oidc providers entries clock skew value. |
| `server.auth.oidc.providers[].discovery_cache_ttl` | `string` | `""` | No | Controls the configured server auth oidc providers entries discovery cache ttl value. |
| `server.auth.oidc.providers[].discovery_url` | `string` | `""` | No | Controls the configured server auth oidc providers entries discovery url value. |
| `server.auth.oidc.providers[].display_name` | `string` | `""` | No | Controls the configured server auth oidc providers entries display name value. |
| `server.auth.oidc.providers[].enabled` | `bool` | `false` | No | Controls the configured server auth oidc providers entries enabled value. |
| `server.auth.oidc.providers[].issuer` | `string` | `""` | No | Controls the configured server auth oidc providers entries issuer value. |
| `server.auth.oidc.providers[].name` | `string` | `""` | No | Controls the configured server auth oidc providers entries name value. |
| `server.auth.oidc.providers[].pkce` | `bool` | `false` | No | Controls the configured server auth oidc providers entries pkce value. |
| `server.auth.oidc.providers[].redirect_uri` | `string` | `""` | No | Controls the configured server auth oidc providers entries redirect uri value. |
| `server.auth.oidc.providers[].revoke_sessions_on_delete` | `bool` | `false` | No | Controls the configured server auth oidc providers entries revoke sessions on delete value. |
| `server.auth.oidc.providers[].role_mapping` | `map[string][]string` | `null` | No | Controls the configured server auth oidc providers entries role mapping value. |
| `server.auth.oidc.providers[].rp_initiated_logout` | `bool` | `false` | No | Controls the configured server auth oidc providers entries rp initiated logout value. |
| `server.auth.oidc.providers[].scopes` | `[]string` | `null` | No | Controls the configured server auth oidc providers entries scopes value. |
| `server.auth.oidc.providers[].token_refresh_interval` | `string` | `""` | No | Controls the configured server auth oidc providers entries token refresh interval value. |
| `server.auth.oidc.providers[].use_nonce` | `bool` | `false` | No | Controls the configured server auth oidc providers entries use nonce value. |
| `server.auth.oidc.providers[].use_state` | `bool` | `false` | No | Controls the configured server auth oidc providers entries use state value. |
| `server.auth.oidc.providers[].username_resolution.allow_custom_on_first_login` | `bool` | `false` | No | Controls the configured server auth oidc providers entries username resolution allow custom on first login value. |
| `server.auth.oidc.providers[].username_resolution.mode` | `string` | `""` | No | Controls the configured server auth oidc providers entries username resolution mode value. |
| `server.auth.saml.enabled` | `bool` | `false` | No | Controls the configured server auth saml enabled value. |
| `server.auth.saml.providers` | `[]config.SAMLProviderConfig` | `null` | No | SAML identity-provider entries; a family and provider must both be enabled. |
| `server.auth.saml.providers[].acs_url` | `string` | `""` | No | Controls the configured server auth saml providers entries acs url value. |
| `server.auth.saml.providers[].admin_groups` | `[]string` | `null` | No | Controls the configured server auth saml providers entries admin groups value. |
| `server.auth.saml.providers[].allow_idp_initiated` | `bool` | `false` | No | Controls the configured server auth saml providers entries allow idp initiated value. |
| `server.auth.saml.providers[].attribute_mapping` | `map[string]string` | `null` | No | Controls the configured server auth saml providers entries attribute mapping value. |
| `server.auth.saml.providers[].auto_generate_cert` | `bool` | `false` | No | Controls the configured server auth saml providers entries auto generate cert value. |
| `server.auth.saml.providers[].auto_register` | `bool` | `false` | No | Controls the configured server auth saml providers entries auto register value. |
| `server.auth.saml.providers[].cert_expiry_days` | `int` | `0` | No | Controls the configured server auth saml providers entries cert expiry days value. |
| `server.auth.saml.providers[].clock_skew` | `string` | `""` | No | Controls the configured server auth saml providers entries clock skew value. |
| `server.auth.saml.providers[].display_name` | `string` | `""` | No | Controls the configured server auth saml providers entries display name value. |
| `server.auth.saml.providers[].enabled` | `bool` | `false` | No | Controls the configured server auth saml providers entries enabled value. |
| `server.auth.saml.providers[].idp_metadata_url` | `string` | `""` | No | Controls the configured server auth saml providers entries idp metadata url value. |
| `server.auth.saml.providers[].idp_metadata_xml` | `string` | `""` | No | Controls the configured server auth saml providers entries idp metadata xml value. |
| `server.auth.saml.providers[].idp_slo_url` | `string` | `""` | No | Controls the configured server auth saml providers entries idp slo url value. |
| `server.auth.saml.providers[].name` | `string` | `""` | No | Controls the configured server auth saml providers entries name value. |
| `server.auth.saml.providers[].nameid_format` | `string` | `""` | No | Controls the configured server auth saml providers entries nameid format value. |
| `server.auth.saml.providers[].role_mapping` | `map[string][]string` | `null` | No | Controls the configured server auth saml providers entries role mapping value. |
| `server.auth.saml.providers[].sign_requests` | `bool` | `false` | No | Controls the configured server auth saml providers entries sign requests value. |
| `server.auth.saml.providers[].slo_enabled` | `bool` | `false` | No | Controls the configured server auth saml providers entries slo enabled value. |
| `server.auth.saml.providers[].sp_cert_path` | `string` | `""` | No | Controls the configured server auth saml providers entries sp cert path value. |
| `server.auth.saml.providers[].sp_entity_id` | `string` | `""` | No | Controls the configured server auth saml providers entries sp entity id value. |
| `server.auth.saml.providers[].sp_key_path` | `string` | `""` | No | Controls the configured server auth saml providers entries sp key path value. |
| `server.auth.saml.providers[].username_resolution.allow_custom_on_first_login` | `bool` | `false` | No | Controls the configured server auth saml providers entries username resolution allow custom on first login value. |
| `server.auth.saml.providers[].username_resolution.mode` | `string` | `""` | No | Controls the configured server auth saml providers entries username resolution mode value. |
| `server.auth.saml.providers[].want_assertions_signed` | `bool` | `false` | No | Controls the configured server auth saml providers entries want assertions signed value. |

### `server.backup`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.backup.encryption.enabled` | `bool` | `false` | No | Controls the configured server backup encryption enabled value. |
| `server.backup.retention.keep_monthly` | `int` | `0` | No | Controls the configured server backup retention keep monthly value. |
| `server.backup.retention.keep_weekly` | `int` | `0` | No | Controls the configured server backup retention keep weekly value. |
| `server.backup.retention.keep_yearly` | `int` | `0` | No | Controls the configured server backup retention keep yearly value. |
| `server.backup.retention.max_backups` | `int` | `1` | No | Controls the configured server backup retention max backups value. |
| `server.backup.retention.max_total_size` | `string` | `"10%"` | No | Controls the configured server backup retention max total size value. |

### `server.baseurl`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.baseurl` | `string` | `"/"` | No | Controls the configured server baseurl value. |

### `server.branding`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.branding.content.about` | `string` | `""` | No | Controls the configured server branding content about value. |
| `server.branding.content.footer` | `string` | `""` | No | Controls the configured server branding content footer value. |
| `server.branding.content.privacy` | `string` | `""` | No | Controls the configured server branding content privacy value. |
| `server.branding.content.terms` | `string` | `""` | No | Controls the configured server branding content terms value. |
| `server.branding.description` | `string` | `"A self-hosted, privacy-respecting internet speed testing service and a free, open-source alternative to commercial speed test sites."` | No | Controls the configured server branding description value. |
| `server.branding.favicon` | `string` | `""` | No | Controls the configured server branding favicon value. |
| `server.branding.logo` | `string` | `""` | No | Controls the configured server branding logo value. |
| `server.branding.tagline` | `string` | `""` | No | Controls the configured server branding tagline value. |
| `server.branding.title` | `string` | `"casspeed"` | No | Controls the configured server branding title value. |

### `server.cache`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.cache.cluster` | `bool` | `false` | No | Controls the configured server cache cluster value. |
| `server.cache.cluster_nodes` | `[]string` | `[]` | No | Controls the configured server cache cluster nodes value. |
| `server.cache.db` | `int` | `0` | No | Controls the configured server cache db value. |
| `server.cache.host` | `string` | `"localhost"` | No | Controls the configured server cache host value. |
| `server.cache.min_idle` | `int` | `2` | No | Controls the configured server cache min idle value. |
| `server.cache.password` | `string` | `""` | No | Controls the configured server cache password value. |
| `server.cache.pool_size` | `int` | `10` | No | Controls the configured server cache pool size value. |
| `server.cache.port` | `int` | `6379` | No | Controls the configured server cache port value. |
| `server.cache.prefix` | `string` | `"casspeed:"` | No | Controls the configured server cache prefix value. |
| `server.cache.timeout` | `string` | `"5s"` | No | Controls the configured server cache timeout value. |
| `server.cache.tls` | `bool` | `false` | No | Controls the configured server cache tls value. |
| `server.cache.tls_ca` | `string` | `""` | No | Controls the configured server cache tls ca value. |
| `server.cache.tls_cert` | `string` | `""` | No | Controls the configured server cache tls cert value. |
| `server.cache.tls_key` | `string` | `""` | No | Controls the configured server cache tls key value. |
| `server.cache.tls_skip_verify` | `bool` | `true` | No | Controls the configured server cache tls skip verify value. |
| `server.cache.ttl` | `string` | `"1h"` | No | Controls the configured server cache ttl value. |
| `server.cache.type` | `string` | `"memory"` | No | Controls the configured server cache type value. |
| `server.cache.url` | `string` | `""` | No | Controls the configured server cache url value. |
| `server.cache.username` | `string` | `""` | No | Controls the configured server cache username value. |

### `server.cluster`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.cluster.display_name` | `string` | `""` | No | Controls the configured server cluster display name value. |
| `server.cluster.node_id` | `string` | `""` | No | Controls the configured server cluster node id value. |
| `server.cluster.prune_after` | `string` | `"1h"` | No | Controls the configured server cluster prune after value. |
| `server.cluster.public_url` | `string` | `""` | No | Controls the configured server cluster public url value. |

### `server.compliance`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.compliance` | `map[string]bool` | `null` | No | Controls the configured server compliance value. |

### `server.contact`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.contact.abuse.email` | `string` | `""` | No | Controls the configured server contact abuse email value. |
| `server.contact.abuse.webhooks` | `map[string]string` | `{}` | No | Controls the configured server contact abuse webhooks value. |
| `server.contact.admin.email` | `string` | `"admin@9bcbefb03c6a"` | No | Controls the configured server contact admin email value. |
| `server.contact.admin.webhooks` | `map[string]string` | `{}` | No | Controls the configured server contact admin webhooks value. |
| `server.contact.dpo.email` | `string` | `""` | No | Controls the configured server contact dpo email value. |
| `server.contact.dpo.name` | `string` | `""` | No | Controls the configured server contact dpo name value. |
| `server.contact.general.email` | `string` | `""` | No | Controls the configured server contact general email value. |
| `server.contact.general.webhooks` | `map[string]string` | `{}` | No | Controls the configured server contact general webhooks value. |
| `server.contact.security.email` | `string` | `"security@9bcbefb03c6a"` | No | Controls the configured server contact security email value. |
| `server.contact.security.webhooks` | `map[string]string` | `{}` | No | Controls the configured server contact security webhooks value. |

### `server.daemonize`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.daemonize` | `bool` | `false` | Yes | Controls the configured server daemonize value. |

### `server.database`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.database.driver` | `string` | `"file"` | Yes | Database backend; the default \`file\` alias selects SQLite for a single node. |
| `server.database.host` | `string` | `""` | Yes | Controls the configured server database host value. |
| `server.database.max_idle` | `int` | `5` | Yes | Controls the configured server database max idle value. |
| `server.database.max_lifetime` | `string` | `"5m"` | Yes | Controls the configured server database max lifetime value. |
| `server.database.max_open` | `int` | `25` | Yes | Controls the configured server database max open value. |
| `server.database.name` | `string` | `""` | Yes | Controls the configured server database name value. |
| `server.database.password` | `string` | `""` | Yes | Controls the configured server database password value. |
| `server.database.port` | `int` | `0` | Yes | Controls the configured server database port value. |
| `server.database.ssl_ca` | `string` | `""` | Yes | Controls the configured server database ssl ca value. |
| `server.database.ssl_cert` | `string` | `""` | Yes | Controls the configured server database ssl cert value. |
| `server.database.ssl_key` | `string` | `""` | Yes | Controls the configured server database ssl key value. |
| `server.database.sslmode` | `string` | `""` | Yes | Controls the configured server database sslmode value. |
| `server.database.token` | `string` | `""` | Yes | Controls the configured server database token value. |
| `server.database.url` | `string` | `""` | Yes | Controls the configured server database url value. |
| `server.database.username` | `string` | `""` | Yes | Controls the configured server database username value. |

### `server.fqdn`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.fqdn` | `string` | `"9bcbefb03c6a"` | No | Controls the configured server fqdn value. |

### `server.geoip`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.geoip.allow_countries` | `[]string` | `[]` | No | Controls the configured server geoip allow countries value. |
| `server.geoip.content_restrictions` | `map[string][]string` | `{}` | No | Controls the configured server geoip content restrictions value. |
| `server.geoip.deny_countries` | `[]string` | `[]` | No | Controls the configured server geoip deny countries value. |
| `server.geoip.presets` | `map[string][]string` | `{}` | No | Controls the configured server geoip presets value. |
| `server.geoip.tor_behavior` | `string` | `"allow"` | No | Controls the configured server geoip tor behavior value. |
| `server.geoip.unknown_behavior` | `string` | `"allow"` | No | Controls the configured server geoip unknown behavior value. |

### `server.group`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.group` | `string` | `"auto"` | No | Controls the configured server group value. |

### `server.healthz`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.healthz.root.enabled` | `bool` | `false` | No | Controls the configured server healthz root enabled value. |

### `server.i18n`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.i18n.available_languages` | `[]string` | `["ar","de","en","es","fr","it"]` | No | Controls the configured server i18n available languages value. |
| `server.i18n.default_language` | `string` | `"en"` | No | Controls the configured server i18n default language value. |

### `server.i2p`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.i2p.binary` | `string` | `""` | No | Controls the configured server i2p binary value. |
| `server.i2p.bootstrap_timeout` | `int` | `300` | No | Controls the configured server i2p bootstrap timeout value. |
| `server.i2p.enabled` | `bool` | `true` | No | Controls the configured server i2p enabled value. |
| `server.i2p.expose` | `bool` | `false` | No | Controls the configured server i2p expose value. |
| `server.i2p.inbound_length` | `int` | `3` | No | Controls the configured server i2p inbound length value. |
| `server.i2p.inbound_quantity` | `int` | `5` | No | Controls the configured server i2p inbound quantity value. |
| `server.i2p.outbound_length` | `int` | `3` | No | Controls the configured server i2p outbound length value. |
| `server.i2p.outbound_quantity` | `int` | `5` | No | Controls the configured server i2p outbound quantity value. |
| `server.i2p.sam_address` | `string` | `"127.0.0.1:7656"` | No | Controls the configured server i2p sam address value. |
| `server.i2p.signature_type` | `int` | `7` | No | Controls the configured server i2p signature type value. |
| `server.i2p.virtual_port` | `int` | `80` | No | Controls the configured server i2p virtual port value. |

### `server.limits`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.limits.idle_timeout` | `string` | `"120s"` | No | Controls the configured server limits idle timeout value. |
| `server.limits.max_active_requests` | `*int` | `null` | No | Controls the configured server limits max active requests value. |
| `server.limits.max_body_size` | `string` | `"10MB"` | No | Controls the configured server limits max body size value. |
| `server.limits.read_timeout` | `string` | `"30s"` | No | Controls the configured server limits read timeout value. |
| `server.limits.write_timeout` | `string` | `"30s"` | No | Controls the configured server limits write timeout value. |

### `server.logs`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.logs.access.custom` | `string` | `""` | No | Controls the configured server logs access custom value. |
| `server.logs.access.enabled` | `*bool` | `null` | No | Controls the configured server logs access enabled value. |
| `server.logs.access.filename` | `string` | `"access.log"` | No | Controls the configured server logs access filename value. |
| `server.logs.access.format` | `string` | `"apache"` | No | Controls the configured server logs access format value. |
| `server.logs.access.keep` | `string` | `""` | No | Controls the configured server logs access keep value. |
| `server.logs.access.rotate` | `string` | `"monthly"` | No | Controls the configured server logs access rotate value. |
| `server.logs.audit.compress` | `bool` | `false` | No | Controls the configured server logs audit compress value. |
| `server.logs.audit.custom` | `string` | `""` | No | Controls the configured server logs audit custom value. |
| `server.logs.audit.enabled` | `bool` | `true` | No | Controls the configured server logs audit enabled value. |
| `server.logs.audit.filename` | `string` | `"audit.log"` | No | Controls the configured server logs audit filename value. |
| `server.logs.audit.format` | `string` | `"json"` | No | Controls the configured server logs audit format value. |
| `server.logs.audit.group` | `string` | `""` | No | Controls the configured server logs audit group value. |
| `server.logs.audit.keep` | `string` | `"none"` | No | Controls the configured server logs audit keep value. |
| `server.logs.audit.rotate` | `string` | `"daily"` | No | Controls the configured server logs audit rotate value. |
| `server.logs.debug.custom` | `string` | `""` | No | Controls the configured server logs debug custom value. |
| `server.logs.debug.enabled` | `*bool` | `false` | No | Controls the configured server logs debug enabled value. |
| `server.logs.debug.filename` | `string` | `"debug.log"` | No | Controls the configured server logs debug filename value. |
| `server.logs.debug.format` | `string` | `"text"` | No | Controls the configured server logs debug format value. |
| `server.logs.debug.keep` | `string` | `""` | No | Controls the configured server logs debug keep value. |
| `server.logs.debug.rotate` | `string` | `""` | No | Controls the configured server logs debug rotate value. |
| `server.logs.defaults.custom` | `string` | `""` | No | Controls the configured server logs defaults custom value. |
| `server.logs.defaults.keep` | `string` | `"none"` | No | Controls the configured server logs defaults keep value. |
| `server.logs.defaults.rotate` | `string` | `"weekly,50MB"` | No | Controls the configured server logs defaults rotate value. |
| `server.logs.error.custom` | `string` | `""` | No | Controls the configured server logs error custom value. |
| `server.logs.error.enabled` | `*bool` | `null` | No | Controls the configured server logs error enabled value. |
| `server.logs.error.filename` | `string` | `"error.log"` | No | Controls the configured server logs error filename value. |
| `server.logs.error.format` | `string` | `"text"` | No | Controls the configured server logs error format value. |
| `server.logs.error.keep` | `string` | `""` | No | Controls the configured server logs error keep value. |
| `server.logs.error.rotate` | `string` | `""` | No | Controls the configured server logs error rotate value. |
| `server.logs.level` | `string` | `""` | No | Controls the configured server logs level value. |
| `server.logs.remote.loki.auth.bearer_token` | `string` | `""` | No | Controls the configured server logs remote loki auth bearer token value. |
| `server.logs.remote.loki.auth.password` | `string` | `""` | No | Controls the configured server logs remote loki auth password value. |
| `server.logs.remote.loki.auth.type` | `string` | `"none"` | No | Controls the configured server logs remote loki auth type value. |
| `server.logs.remote.loki.auth.username` | `string` | `""` | No | Controls the configured server logs remote loki auth username value. |
| `server.logs.remote.loki.batch_size` | `int` | `1000` | No | Controls the configured server logs remote loki batch size value. |
| `server.logs.remote.loki.enabled` | `bool` | `false` | No | Controls the configured server logs remote loki enabled value. |
| `server.logs.remote.loki.flush_interval` | `string` | `"1s"` | No | Controls the configured server logs remote loki flush interval value. |
| `server.logs.remote.loki.labels` | `map[string]string` | `{"environment":"","service":"casspeed"}` | No | Controls the configured server logs remote loki labels value. |
| `server.logs.remote.loki.push_url` | `string` | `""` | No | Controls the configured server logs remote loki push url value. |
| `server.logs.remote.loki.queue_capacity` | `int` | `10000` | No | Controls the configured server logs remote loki queue capacity value. |
| `server.logs.remote.loki.tenant_id` | `string` | `""` | No | Controls the configured server logs remote loki tenant id value. |
| `server.logs.remote.syslog.address` | `string` | `""` | No | Controls the configured server logs remote syslog address value. |
| `server.logs.remote.syslog.app_name` | `string` | `"casspeed"` | No | Controls the configured server logs remote syslog app name value. |
| `server.logs.remote.syslog.enabled` | `bool` | `false` | No | Controls the configured server logs remote syslog enabled value. |
| `server.logs.remote.syslog.facility` | `string` | `"user"` | No | Controls the configured server logs remote syslog facility value. |
| `server.logs.remote.syslog.tls.ca_file` | `string` | `""` | No | Controls the configured server logs remote syslog tls ca file value. |
| `server.logs.remote.syslog.tls.client_cert_file` | `string` | `""` | No | Controls the configured server logs remote syslog tls client cert file value. |
| `server.logs.remote.syslog.tls.client_key_file` | `string` | `""` | No | Controls the configured server logs remote syslog tls client key file value. |
| `server.logs.remote.syslog.tls.verify_peer` | `bool` | `true` | No | Controls the configured server logs remote syslog tls verify peer value. |
| `server.logs.remote.syslog.transport` | `string` | `"udp"` | No | Controls the configured server logs remote syslog transport value. |
| `server.logs.security.custom` | `string` | `""` | No | Controls the configured server logs security custom value. |
| `server.logs.security.enabled` | `*bool` | `null` | No | Controls the configured server logs security enabled value. |
| `server.logs.security.filename` | `string` | `"security.log"` | No | Controls the configured server logs security filename value. |
| `server.logs.security.format` | `string` | `"fail2ban"` | No | Controls the configured server logs security format value. |
| `server.logs.security.keep` | `string` | `""` | No | Controls the configured server logs security keep value. |
| `server.logs.security.rotate` | `string` | `""` | No | Controls the configured server logs security rotate value. |
| `server.logs.server.custom` | `string` | `""` | No | Controls the configured server logs server custom value. |
| `server.logs.server.enabled` | `*bool` | `null` | No | Controls the configured server logs server enabled value. |
| `server.logs.server.filename` | `string` | `"server.log"` | No | Controls the configured server logs server filename value. |
| `server.logs.server.format` | `string` | `"text"` | No | Controls the configured server logs server format value. |
| `server.logs.server.keep` | `string` | `""` | No | Controls the configured server logs server keep value. |
| `server.logs.server.rotate` | `string` | `""` | No | Controls the configured server logs server rotate value. |

### `server.maintenance`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.maintenance.cleanup.disk_threshold` | `int` | `90` | No | Controls the configured server maintenance cleanup disk threshold value. |
| `server.maintenance.cleanup.log_retention_days` | `int` | `7` | No | Controls the configured server maintenance cleanup log retention days value. |
| `server.maintenance.notify.on_enter` | `bool` | `true` | No | Controls the configured server maintenance notify on enter value. |
| `server.maintenance.notify.on_exit` | `bool` | `true` | No | Controls the configured server maintenance notify on exit value. |
| `server.maintenance.self_healing.max_attempts` | `int` | `0` | No | Controls the configured server maintenance self healing max attempts value. |
| `server.maintenance.self_healing.retry_interval` | `string` | `"30s"` | No | Controls the configured server maintenance self healing retry interval value. |

### `server.metrics`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.metrics.auth.allow_unauthenticated` | `bool` | `false` | No | Controls the configured server metrics auth allow unauthenticated value. |
| `server.metrics.duration_buckets` | `[]float64` | `[0.001,0.005,0.01,0.025,0.05,0.1,0.25,0.5,1,2.5,5,10]` | No | Controls the configured server metrics duration buckets value. |
| `server.metrics.enabled` | `bool` | `true` | No | Controls the configured server metrics enabled value. |
| `server.metrics.include_runtime` | `bool` | `true` | No | Controls the configured server metrics include runtime value. |
| `server.metrics.include_system` | `bool` | `true` | No | Controls the configured server metrics include system value. |
| `server.metrics.loki.max_age` | `string` | `"1h"` | No | Controls the configured server metrics loki max age value. |
| `server.metrics.loki.max_entries` | `int` | `1000` | No | Controls the configured server metrics loki max entries value. |
| `server.metrics.root.enabled` | `bool` | `true` | No | Controls the configured server metrics root enabled value. |
| `server.metrics.size_buckets` | `[]int64` | `[100,1000,10000,100000,1000000,10000000]` | No | Controls the configured server metrics size buckets value. |

### `server.mode`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.mode` | `string` | `"production"` | No | production, development, or debug |

### `server.notifications`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.notifications.backup_failure` | `bool` | `true` | No | Controls the configured server notifications backup failure value. |
| `server.notifications.backup_success` | `bool` | `false` | No | Controls the configured server notifications backup success value. |
| `server.notifications.email.events` | `map[string]bool` | `{"backup_complete":false,"backup_failed":true,"login_alert":true,"password_changed":true,"recovery_key_used":true,"recovery_keys_low":true,"scheduler_error":true,"security_alert":true,"shutdown":false,"ssl_expiring":true,"ssl_renewal_failed":true,"ssl_renewed":false,"startup":false,"token_regenerated":true,"two_factor_changed":true,"update_available":false,"update_failed":true,"update_installed":true,"update_staged":true,"welcome":true}` | No | Controls the configured server notifications email events value. |
| `server.notifications.email.from.email` | `string` | `"no-reply@9bcbefb03c6a"` | No | Controls the configured server notifications email from email value. |
| `server.notifications.email.from.name` | `string` | `"CasSpeed"` | No | Controls the configured server notifications email from name value. |
| `server.notifications.email.smtp.host` | `string` | `""` | No | Controls the configured server notifications email smtp host value. |
| `server.notifications.email.smtp.password` | `string` | `""` | No | Controls the configured server notifications email smtp password value. |
| `server.notifications.email.smtp.port` | `int` | `587` | No | Controls the configured server notifications email smtp port value. |
| `server.notifications.email.smtp.tls` | `string` | `"auto"` | No | Controls the configured server notifications email smtp tls value. |
| `server.notifications.email.smtp.username` | `string` | `""` | No | Controls the configured server notifications email smtp username value. |
| `server.notifications.retention_days` | `int` | `30` | No | Controls the configured server notifications retention days value. |
| `server.notifications.security_alerts` | `bool` | `true` | No | Controls the configured server notifications security alerts value. |
| `server.notifications.ssl_expiring` | `bool` | `true` | No | Controls the configured server notifications ssl expiring value. |
| `server.notifications.ssl_expiring_days` | `int` | `7` | No | Controls the configured server notifications ssl expiring days value. |
| `server.notifications.ssl_renewal_failure` | `bool` | `true` | No | Controls the configured server notifications ssl renewal failure value. |
| `server.notifications.update_available` | `bool` | `false` | No | Controls the configured server notifications update available value. |
| `server.notifications.webui.duration` | `int` | `3` | No | Controls the configured server notifications webui duration value. |
| `server.notifications.webui.position` | `string` | `"top-right"` | No | Controls the configured server notifications webui position value. |
| `server.notifications.webui.warning_duration` | `int` | `5` | No | Controls the configured server notifications webui warning duration value. |

### `server.pages`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.pages.contact.antispam.ban_hours` | `int` | `24` | No | Controls the configured server pages contact antispam ban hours value. |
| `server.pages.contact.antispam.blocked_email_domains` | `[]string` | `null` | No | Controls the configured server pages contact antispam blocked email domains value. |
| `server.pages.contact.antispam.blocked_words` | `[]string` | `null` | No | Controls the configured server pages contact antispam blocked words value. |
| `server.pages.contact.antispam.duplicate_window_hours` | `int` | `24` | No | Controls the configured server pages contact antispam duplicate window hours value. |
| `server.pages.contact.antispam.global` | `int` | `60` | No | Controls the configured server pages contact antispam global value. |
| `server.pages.contact.antispam.honeypot` | `bool` | `true` | No | Controls the configured server pages contact antispam honeypot value. |
| `server.pages.contact.antispam.max_age_seconds` | `int` | `43200` | No | Controls the configured server pages contact antispam max age seconds value. |
| `server.pages.contact.antispam.max_links` | `int` | `10` | No | Controls the configured server pages contact antispam max links value. |
| `server.pages.contact.antispam.min_fill_seconds` | `int` | `3` | No | Controls the configured server pages contact antispam min fill seconds value. |
| `server.pages.contact.antispam.per_email` | `int` | `3` | No | Controls the configured server pages contact antispam per email value. |
| `server.pages.contact.antispam.per_ip` | `int` | `5` | No | Controls the configured server pages contact antispam per ip value. |
| `server.pages.contact.antispam.reject_markup` | `bool` | `true` | No | Controls the configured server pages contact antispam reject markup value. |
| `server.pages.contact.antispam.review_max_seconds` | `int` | `900` | No | Controls the configured server pages contact antispam review max seconds value. |
| `server.pages.contact.antispam.review_min_seconds` | `int` | `2` | No | Controls the configured server pages contact antispam review min seconds value. |
| `server.pages.contact.antispam.strikes` | `int` | `3` | No | Controls the configured server pages contact antispam strikes value. |
| `server.pages.contact.antispam.window` | `string` | `"1h"` | No | Controls the configured server pages contact antispam window value. |
| `server.pages.contact.captcha` | `string` | `"simple"` | No | Controls the configured server pages contact captcha value. |
| `server.pages.contact.captcha_secret_key` | `string` | `""` | No | Controls the configured server pages contact captcha secret key value. |
| `server.pages.contact.captcha_site_key` | `string` | `""` | No | Controls the configured server pages contact captcha site key value. |
| `server.pages.contact.enabled` | `bool` | `true` | No | Controls the configured server pages contact enabled value. |
| `server.pages.contact.success_message` | `string` | `"Thank you for your message. We'll respond soon."` | No | Controls the configured server pages contact success message value. |
| `server.pages.help.content` | `string` | `""` | No | Controls the configured server pages help content value. |
| `server.pages.help.mcp` | `string` | `""` | No | Controls the configured server pages help mcp value. |
| `server.pages.security_policy` | `string` | `""` | No | Controls the configured server pages security policy value. |

### `server.pidfile`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.pidfile` | `bool` | `true` | Yes | Controls the configured server pidfile value. |

### `server.port`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.port` | `number or string` | `"random unused port in 64000–64999; 80 in application containers"` | Yes | HTTP/HTTPS listener port. |

### `server.privacy`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.privacy.consent.buttons.accept` | `string` | `"I Agree"` | No | Controls the configured server privacy consent buttons accept value. |
| `server.privacy.consent.buttons.decline` | `string` | `"Decline"` | No | Controls the configured server privacy consent buttons decline value. |
| `server.privacy.consent.message` | `string` | `"In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold."` | No | Controls the configured server privacy consent message value. |
| `server.privacy.consent.message_if_sold` | `string` | `"In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy."` | No | Controls the configured server privacy consent message if sold value. |
| `server.privacy.consent.policy.text` | `string` | `"Privacy Policy"` | No | Controls the configured server privacy consent policy text value. |
| `server.privacy.consent.policy.url` | `string` | `"/server/privacy"` | No | Controls the configured server privacy consent policy url value. |
| `server.privacy.consent.policy.version` | `string` | `"1"` | No | Controls the configured server privacy consent policy version value. |
| `server.privacy.consent.position` | `string` | `"bottom"` | No | Controls the configured server privacy consent position value. |
| `server.privacy.consent.preferences_text` | `string` | `"Manage Preferences"` | No | Controls the configured server privacy consent preferences text value. |
| `server.privacy.consent.show_preferences` | `bool` | `true` | No | Controls the configured server privacy consent show preferences value. |
| `server.privacy.consent.show_until_acknowledged` | `bool` | `true` | No | Controls the configured server privacy consent show until acknowledged value. |
| `server.privacy.cookies.analytics.description` | `string` | `"Help us understand how visitors use our site to improve the experience."` | No | Controls the configured server privacy cookies analytics description value. |
| `server.privacy.cookies.analytics.description_suffix_not_sold` | `string` | `"Analytics data is anonymized and never sold."` | No | Controls the configured server privacy cookies analytics description suffix not sold value. |
| `server.privacy.cookies.analytics.description_suffix_sold` | `string` | `"Analytics data may be shared with third parties."` | No | Controls the configured server privacy cookies analytics description suffix sold value. |
| `server.privacy.cookies.analytics.enabled` | `bool` | `true` | No | Controls the configured server privacy cookies analytics enabled value. |
| `server.privacy.cookies.essential.description` | `string` | `"Required for the site to function. Includes session management, security tokens (CSRF), and authentication. These cookies are strictly necessary and cannot be disabled."` | No | Controls the configured server privacy cookies essential description value. |
| `server.privacy.cookies.essential.enabled` | `bool` | `true` | No | Controls the configured server privacy cookies essential enabled value. |
| `server.privacy.cookies.preferences.description` | `string` | `"Remember your settings such as theme (dark/light), language, and UI preferences. Without it nothing is saved and the defaults apply on each visit."` | No | Controls the configured server privacy cookies preferences description value. |
| `server.privacy.cookies.preferences.enabled` | `bool` | `true` | No | Controls the configured server privacy cookies preferences enabled value. |
| `server.privacy.data.sharing` | `[]config.PrivacySharingRule` | `[{"condition":"analytics","when":"Tracking configured (server.tracking.type set) AND user consents","data":"Anonymized: page views, browser type, country"},{"condition":"email","when":"SMTP configured for sending emails","data":"Email address, message content"},{"condition":"user_initiated","when":"User explicitly shares content","data":"Whatever user chooses to share"}]` | No | Controls the configured server privacy data sharing value. |
| `server.privacy.data.sharing[].condition` | `string` | `""` | No | Controls the configured server privacy data sharing entries condition value. |
| `server.privacy.data.sharing[].data` | `string` | `""` | No | Controls the configured server privacy data sharing entries data value. |
| `server.privacy.data.sharing[].when` | `string` | `""` | No | Controls the configured server privacy data sharing entries when value. |
| `server.privacy.data.sold` | `bool` | `false` | No | Controls the configured server privacy data sold value. |
| `server.privacy.data.stored_on_server` | `bool` | `true` | No | Controls the configured server privacy data stored on server value. |
| `server.privacy.hash_report_ips` | `bool` | `false` | No | Controls the configured server privacy hash report ips value. |
| `server.privacy.retention.deletion_available` | `bool` | `true` | No | Controls the configured server privacy retention deletion available value. |
| `server.privacy.retention.export_available` | `bool` | `true` | No | Controls the configured server privacy retention export available value. |
| `server.privacy.retention.period` | `string` | `"Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months."` | No | Controls the configured server privacy retention period value. |
| `server.privacy.third_party.services` | `[]config.PrivacyThirdPartyService` | `[]` | No | Controls the configured server privacy third party services value. |
| `server.privacy.third_party.services[].data_sent` | `string` | `""` | No | Controls the configured server privacy third party services entries data sent value. |
| `server.privacy.third_party.services[].name` | `string` | `""` | No | Controls the configured server privacy third party services entries name value. |
| `server.privacy.third_party.services[].policy_url` | `string` | `""` | No | Controls the configured server privacy third party services entries policy url value. |
| `server.privacy.third_party.services[].purpose` | `string` | `""` | No | Controls the configured server privacy third party services entries purpose value. |

### `server.rate_limit`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.rate_limit.auth.login.requests` | `int` | `5` | No | Controls the configured server rate limit auth login requests value. |
| `server.rate_limit.auth.login.window` | `int` | `900` | No | Controls the configured server rate limit auth login window value. |
| `server.rate_limit.auth.password_reset.requests` | `int` | `3` | No | Controls the configured server rate limit auth password reset requests value. |
| `server.rate_limit.auth.password_reset.window` | `int` | `3600` | No | Controls the configured server rate limit auth password reset window value. |
| `server.rate_limit.auth.registration.requests` | `int` | `5` | No | Controls the configured server rate limit auth registration requests value. |
| `server.rate_limit.auth.registration.window` | `int` | `3600` | No | Controls the configured server rate limit auth registration window value. |
| `server.rate_limit.auth_failures.requests` | `int` | `5` | No | Controls the configured server rate limit auth failures requests value. |
| `server.rate_limit.auth_failures.window` | `int` | `900` | No | Controls the configured server rate limit auth failures window value. |
| `server.rate_limit.global_burst` | `int` | `240` | No | Controls the configured server rate limit global burst value. |
| `server.rate_limit.health.requests` | `int` | `120` | No | Controls the configured server rate limit health requests value. |
| `server.rate_limit.health.window` | `int` | `60` | No | Controls the configured server rate limit health window value. |
| `server.rate_limit.read.requests` | `int` | `120` | No | Controls the configured server rate limit read requests value. |
| `server.rate_limit.read.window` | `int` | `60` | No | Controls the configured server rate limit read window value. |
| `server.rate_limit.strict.requests` | `int` | `10` | No | Controls the configured server rate limit strict requests value. |
| `server.rate_limit.strict.window` | `int` | `900` | No | Controls the configured server rate limit strict window value. |
| `server.rate_limit.write.requests` | `int` | `10` | No | Controls the configured server rate limit write requests value. |
| `server.rate_limit.write.window` | `int` | `60` | No | Controls the configured server rate limit write window value. |

### `server.restore`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.restore.max_archive_size` | `string` | `"20GB"` | No | Controls the configured server restore max archive size value. |
| `server.restore.max_expanded_size` | `string` | `"50GB"` | No | Controls the configured server restore max expanded size value. |
| `server.restore.max_files` | `int64` | `1000000` | No | Controls the configured server restore max files value. |
| `server.restore.max_path_length` | `int` | `4096` | No | Controls the configured server restore max path length value. |

### `server.scheduler`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.scheduler.catch_up_window` | `string` | `"1h"` | No | Controls the configured server scheduler catch up window value. |
| `server.scheduler.tasks` | `map[string]config.ScheduledTask` | `{"backup_daily":{"Enabled":true,"Schedule":"0 2 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"backup_hourly":{"Enabled":false,"Schedule":"@hourly","RetryOnFail":false,"RetryDelay":"","Timeout":""},"blocklist_update":{"Enabled":true,"Schedule":"0 4 * * *","RetryOnFail":true,"RetryDelay":"1h","Timeout":""},"breach_notification_worker":{"Enabled":true,"Schedule":"*/1 * * * *","RetryOnFail":true,"RetryDelay":"5m","Timeout":""},"cluster_heartbeat":{"Enabled":true,"Schedule":"@every 30s","RetryOnFail":false,"RetryDelay":"","Timeout":""},"cve_update":{"Enabled":true,"Schedule":"0 5 * * *","RetryOnFail":true,"RetryDelay":"5m","Timeout":"1h"},"geoip_update":{"Enabled":true,"Schedule":"0 3 * * 0","RetryOnFail":true,"RetryDelay":"5m","Timeout":"1h"},"healthcheck_self":{"Enabled":true,"Schedule":"@every 5m","RetryOnFail":false,"RetryDelay":"","Timeout":""},"i2p_health":{"Enabled":true,"Schedule":"@every 10m","RetryOnFail":false,"RetryDelay":"","Timeout":""},"ip_block_cleanup":{"Enabled":true,"Schedule":"@every 1m","RetryOnFail":false,"RetryDelay":"","Timeout":""},"keyserver_retry":{"Enabled":true,"Schedule":"@every 15m","RetryOnFail":false,"RetryDelay":"","Timeout":""},"learned_origins_cleanup":{"Enabled":true,"Schedule":"0 3 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"log_rotation":{"Enabled":true,"Schedule":"0 0 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"privacy_request_cleanup":{"Enabled":true,"Schedule":"45 3 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"privacy_request_worker":{"Enabled":true,"Schedule":"*/1 * * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"public_ip_refresh":{"Enabled":true,"Schedule":"@every 12h","RetryOnFail":false,"RetryDelay":"","Timeout":""},"saml_certificate_rotation":{"Enabled":true,"Schedule":"0 4 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"security_cleanup":{"Enabled":true,"Schedule":"30 3 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"session_cleanup":{"Enabled":true,"Schedule":"*/15 * * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"ssl_renewal":{"Enabled":true,"Schedule":"0 3 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"token_cleanup":{"Enabled":true,"Schedule":"*/15 * * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""},"tor_health":{"Enabled":true,"Schedule":"@every 10m","RetryOnFail":false,"RetryDelay":"","Timeout":""},"update_check":{"Enabled":true,"Schedule":"0 6 * * *","RetryOnFail":false,"RetryDelay":"","Timeout":""}}` | No | Controls the configured server scheduler tasks value. |
| `server.scheduler.tasks.{key}.enabled` | `bool` | `false` | No | Controls the configured server scheduler tasks entries enabled value. |
| `server.scheduler.tasks.{key}.retry_delay` | `string` | `""` | No | Controls the configured server scheduler tasks entries retry delay value. |
| `server.scheduler.tasks.{key}.retry_on_fail` | `bool` | `false` | No | Controls the configured server scheduler tasks entries retry on fail value. |
| `server.scheduler.tasks.{key}.schedule` | `string` | `""` | No | Controls the configured server scheduler tasks entries schedule value. |
| `server.scheduler.tasks.{key}.timeout` | `string` | `""` | No | Controls the configured server scheduler tasks entries timeout value. |
| `server.scheduler.timezone` | `string` | `"America/New_York"` | No | Controls the configured server scheduler timezone value. |

### `server.security`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.security.account_lockout.hard_lock_attempts` | `int` | `10` | No | Controls the configured server security account lockout hard lock attempts value. |
| `server.security.account_lockout.hard_lock_duration` | `string` | `"1h"` | No | Controls the configured server security account lockout hard lock duration value. |
| `server.security.account_lockout.hard_lock_window` | `string` | `"1h"` | No | Controls the configured server security account lockout hard lock window value. |
| `server.security.account_lockout.permanent_lock_attempts` | `int` | `15` | No | Controls the configured server security account lockout permanent lock attempts value. |
| `server.security.account_lockout.permanent_lock_window` | `string` | `"24h"` | No | Controls the configured server security account lockout permanent lock window value. |
| `server.security.account_lockout.soft_lock_attempts` | `int` | `5` | No | Controls the configured server security account lockout soft lock attempts value. |
| `server.security.account_lockout.soft_lock_duration` | `string` | `"15m"` | No | Controls the configured server security account lockout soft lock duration value. |
| `server.security.account_lockout.soft_lock_window` | `string` | `"15m"` | No | Controls the configured server security account lockout soft lock window value. |
| `server.security.allowlist` | `[]config.SecurityAllowlistEntry` | `[]` | No | Controls the configured server security allowlist value. |
| `server.security.allowlist[].cidr` | `string` | `""` | No | Controls the configured server security allowlist entries cidr value. |
| `server.security.allowlist[].description` | `string` | `""` | No | Controls the configured server security allowlist entries description value. |
| `server.security.blocklist` | `[]string` | `[]` | No | Controls the configured server security blocklist value. |
| `server.security.blocklists.action` | `string` | `"reject"` | No | Controls the configured server security blocklists action value. |
| `server.security.blocklists.auto_update` | `bool` | `true` | No | Controls the configured server security blocklists auto update value. |
| `server.security.blocklists.enabled` | `bool` | `true` | No | Controls the configured server security blocklists enabled value. |
| `server.security.blocklists.extra_sources` | `[]config.BlocklistSource` | `[]` | No | Controls the configured server security blocklists extra sources value. |
| `server.security.blocklists.extra_sources[].enabled` | `bool` | `false` | No | Controls the configured server security blocklists extra sources entries enabled value. |
| `server.security.blocklists.extra_sources[].format` | `string` | `""` | No | Controls the configured server security blocklists extra sources entries format value. |
| `server.security.blocklists.extra_sources[].id` | `string` | `""` | No | Controls the configured server security blocklists extra sources entries id value. |
| `server.security.blocklists.extra_sources[].type` | `string` | `""` | No | Controls the configured server security blocklists extra sources entries type value. |
| `server.security.blocklists.extra_sources[].url` | `string` | `""` | No | Controls the configured server security blocklists extra sources entries url value. |
| `server.security.blocklists.log_blocked` | `bool` | `true` | No | Controls the configured server security blocklists log blocked value. |
| `server.security.blocklists.reject_message` | `string` | `""` | No | Controls the configured server security blocklists reject message value. |
| `server.security.ip_blocks.enabled` | `bool` | `true` | No | Controls the configured server security ip blocks enabled value. |
| `server.security.ip_blocks.escalation` | `bool` | `true` | No | Controls the configured server security ip blocks escalation value. |
| `server.security.ip_blocks.first_duration` | `string` | `"1h"` | No | Controls the configured server security ip blocks first duration value. |
| `server.security.ip_blocks.history_retention_days` | `int` | `90` | No | Controls the configured server security ip blocks history retention days value. |
| `server.security.ip_blocks.max_duration` | `string` | `"168h"` | No | Controls the configured server security ip blocks max duration value. |
| `server.security.password.history_count` | `int` | `0` | No | Controls the configured server security password history count value. |
| `server.security.password.max_age_days` | `int` | `0` | No | Controls the configured server security password max age days value. |
| `server.security.password.min_length` | `int` | `8` | No | Controls the configured server security password min length value. |
| `server.security.password.require_lowercase` | `bool` | `false` | No | Controls the configured server security password require lowercase value. |
| `server.security.password.require_number` | `bool` | `false` | No | Controls the configured server security password require number value. |
| `server.security.password.require_special` | `bool` | `false` | No | Controls the configured server security password require special value. |
| `server.security.password.require_uppercase` | `bool` | `false` | No | Controls the configured server security password require uppercase value. |
| `server.security.reports.retention_days` | `int` | `365` | No | Controls the configured server security reports retention days value. |

### `server.seo`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.seo.author` | `string` | `""` | No | Controls the configured server seo author value. |
| `server.seo.canonical` | `string` | `""` | No | Controls the configured server seo canonical value. |
| `server.seo.keywords` | `[]string` | `[]` | No | Controls the configured server seo keywords value. |
| `server.seo.meta_tags` | `map[string]string` | `null` | No | Controls the configured server seo meta tags value. |
| `server.seo.noindex` | `bool` | `false` | No | Controls the configured server seo noindex value. |
| `server.seo.og_image` | `string` | `""` | No | Controls the configured server seo og image value. |
| `server.seo.opengraph.enabled` | `bool` | `true` | No | Controls the configured server seo opengraph enabled value. |
| `server.seo.opengraph.site_name` | `string` | `""` | No | Controls the configured server seo opengraph site name value. |
| `server.seo.opengraph.type` | `string` | `"website"` | No | Controls the configured server seo opengraph type value. |
| `server.seo.title_separator` | `string` | `" - "` | No | Controls the configured server seo title separator value. |
| `server.seo.twitter.card` | `string` | `"summary_large_image"` | No | Controls the configured server seo twitter card value. |
| `server.seo.twitter.creator` | `string` | `""` | No | Controls the configured server seo twitter creator value. |
| `server.seo.twitter.enabled` | `bool` | `true` | No | Controls the configured server seo twitter enabled value. |
| `server.seo.twitter_handle` | `string` | `""` | No | Controls the configured server seo twitter handle value. |

### `server.session`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.session.admin.cookie_name` | `string` | `"admin_session"` | No | Controls the configured server session admin cookie name value. |
| `server.session.admin.idle_timeout` | `string` | `"24h"` | No | Controls the configured server session admin idle timeout value. |
| `server.session.admin.max_age` | `string` | `"30d"` | No | Controls the configured server session admin max age value. |
| `server.session.extend_on_activity` | `bool` | `true` | No | Controls the configured server session extend on activity value. |
| `server.session.http_only` | `bool` | `true` | No | Controls the configured server session http only value. |
| `server.session.same_site` | `string` | `"strict"` | No | Controls the configured server session same site value. |
| `server.session.secure` | `string` | `"auto"` | No | Controls the configured server session secure value. |
| `server.session.user.cookie_name` | `string` | `"user_session"` | No | Controls the configured server session user cookie name value. |
| `server.session.user.idle_timeout` | `string` | `"24h"` | No | Controls the configured server session user idle timeout value. |
| `server.session.user.max_age` | `string` | `"7d"` | No | Controls the configured server session user max age value. |

### `server.ssl`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.ssl.cert` | `string` | `""` | Yes | Certificate file used by the HTTPS listener. |
| `server.ssl.enabled` | `bool` | `false` | Yes | Enables the HTTPS listener. |
| `server.ssl.key` | `string` | `""` | Yes | Private key file used by the HTTPS listener. |
| `server.ssl.letsencrypt.challenge` | `string` | `"http-01"` | No | Challenge accepts http-01, tls-alpn-01, or dns-01. |
| `server.ssl.letsencrypt.dns_credentials` | `map[string]string` | `{}` | No | Controls the configured server ssl letsencrypt dns credentials value. |
| `server.ssl.letsencrypt.dns_provider` | `string` | `""` | No | Controls the configured server ssl letsencrypt dns provider value. |
| `server.ssl.letsencrypt.domains` | `[]string` | `null` | No | Controls the configured server ssl letsencrypt domains value. |
| `server.ssl.letsencrypt.email` | `string` | `"admin@9bcbefb03c6a"` | No | Controls the configured server ssl letsencrypt email value. |
| `server.ssl.letsencrypt.enabled` | `bool` | `false` | No | Controls the configured server ssl letsencrypt enabled value. |
| `server.ssl.letsencrypt.staging` | `bool` | `false` | No | Controls the configured server ssl letsencrypt staging value. |
| `server.ssl.min_version` | `string` | `"TLS1.2"` | Yes | Minimum TLS protocol version accepted by the HTTPS listener. |

### `server.tor`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.tor.allow_user_preference` | `bool` | `true` | No | Controls the configured server tor allow user preference value. |
| `server.tor.bandwidth_burst` | `string` | `"2 MB"` | No | Controls the configured server tor bandwidth burst value. |
| `server.tor.bandwidth_rate` | `string` | `"1 MB"` | No | Controls the configured server tor bandwidth rate value. |
| `server.tor.binary` | `string` | `""` | No | Controls the configured server tor binary value. |
| `server.tor.bootstrap_timeout` | `int` | `180` | No | Controls the configured server tor bootstrap timeout value. |
| `server.tor.circuit_timeout` | `int` | `60` | No | Controls the configured server tor circuit timeout value. |
| `server.tor.close_circuit_on_stream_limit` | `bool` | `true` | No | Controls the configured server tor close circuit on stream limit value. |
| `server.tor.contact_email` | `string` | `""` | No | Controls the configured server tor contact email value. |
| `server.tor.expose` | `bool` | `false` | No | Controls the configured server tor expose value. |
| `server.tor.max_circuits` | `int` | `32` | No | Controls the configured server tor max circuits value. |
| `server.tor.max_monthly_bandwidth` | `string` | `"100 GB"` | No | Controls the configured server tor max monthly bandwidth value. |
| `server.tor.max_streams_per_circuit` | `int` | `100` | No | Controls the configured server tor max streams per circuit value. |
| `server.tor.num_intro_points` | `int` | `3` | No | Controls the configured server tor num intro points value. |
| `server.tor.safe_logging` | `bool` | `true` | No | Controls the configured server tor safe logging value. |
| `server.tor.startup_timeout` | `int` | `60` | No | Controls the configured server tor startup timeout value. |
| `server.tor.use_network` | `bool` | `false` | No | Controls the configured server tor use network value. |
| `server.tor.virtual_port` | `int` | `80` | No | Controls the configured server tor virtual port value. |

### `server.tracking`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.tracking.id` | `string` | `""` | No | Controls the configured server tracking id value. |
| `server.tracking.type` | `string` | `"none"` | No | Controls the configured server tracking type value. |
| `server.tracking.url` | `string` | `""` | No | Controls the configured server tracking url value. |

### `server.trusted_proxies`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.trusted_proxies.additional` | `[]string` | `null` | No | Controls the configured server trusted proxies additional value. |
| `server.trusted_proxies.client_ip_header` | `string` | `"auto"` | No | Controls the configured server trusted proxies client ip header value. |

### `server.update`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.update.agent_min_version` | `string` | `""` | No | Controls the configured server update agent min version value. |
| `server.update.auto_install` | `bool` | `false` | No | Controls the configured server update auto install value. |
| `server.update.branch` | `string` | `"stable"` | No | Controls the configured server update branch value. |
| `server.update.cli_min_version` | `string` | `""` | No | Controls the configured server update cli min version value. |
| `server.update.defer_days` | `int` | `0` | No | Controls the configured server update defer days value. |

### `server.user`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.user` | `string` | `"auto"` | No | Controls the configured server user value. |

### `server.users`

| Key | Type | Default | Restart | Meaning |
|---|---|---|---|---|
| `server.users.auth.allow_2fa` | `bool` | `true` | No | Controls the configured server users auth allow 2fa value. |
| `server.users.auth.password_min_length` | `int` | `[configured; value redacted]` | No | Controls the configured server users auth password min length value. |
| `server.users.auth.password_require_number` | `bool` | `false` | No | Controls the configured server users auth password require number value. |
| `server.users.auth.password_require_special` | `bool` | `false` | No | Controls the configured server users auth password require special value. |
| `server.users.auth.password_require_uppercase` | `bool` | `false` | No | Controls the configured server users auth password require uppercase value. |
| `server.users.auth.require_2fa` | `bool` | `false` | No | Controls the configured server users auth require 2fa value. |
| `server.users.enabled` | `bool` | `true` | No | Controls the configured server users enabled value. |
| `server.users.registration.allowed_domains` | `[]string` | `null` | No | Controls the configured server users registration allowed domains value. |
| `server.users.registration.blocked_domains` | `[]string` | `null` | No | Controls the configured server users registration blocked domains value. |
| `server.users.registration.invite_expiration` | `string` | `"7d"` | No | Controls the configured server users registration invite expiration value. |
| `server.users.registration.mode` | `string` | `"open"` | No | Controls the configured server users registration mode value. |
| `server.users.registration.require_email_verification` | `bool` | `true` | No | Controls the configured server users registration require email verification value. |
| `server.users.roles.available` | `[]string` | `["admin","moderator","user"]` | No | Controls the configured server users roles available value. |
| `server.users.roles.default` | `string` | `"user"` | No | Controls the configured server users roles default value. |
| `server.users.roles.permissions` | `map[string][]string` | `{}` | No | Controls the configured server users roles permissions value. |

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
| `web.announcements.enabled` | `bool` | `true` | No | Controls the configured web announcements enabled value. |
| `web.announcements.messages` | `[]config.WebAnnouncement` | `[]` | No | Controls the configured web announcements messages value. |
| `web.announcements.messages[].dismissible` | `bool` | `false` | No | Controls the configured web announcements messages entries dismissible value. |
| `web.announcements.messages[].end` | `string` | `""` | No | Controls the configured web announcements messages entries end value. |
| `web.announcements.messages[].id` | `string` | `""` | No | Controls the configured web announcements messages entries id value. |
| `web.announcements.messages[].message` | `string` | `""` | No | Controls the configured web announcements messages entries message value. |
| `web.announcements.messages[].start` | `string` | `""` | No | Controls the configured web announcements messages entries start value. |
| `web.announcements.messages[].title` | `string` | `""` | No | Controls the configured web announcements messages entries title value. |
| `web.announcements.messages[].type` | `string` | `""` | No | Controls the configured web announcements messages entries type value. |
| `web.cors` | `string` | `"*"` | No | Controls the configured web cors value. |
| `web.csp.reports_sample_rate` | `int` | `100` | No | Controls the configured web csp reports sample rate value. |
| `web.llms.custom_sections` | `[]config.LLMSCustomSection` | `[]` | No | Controls the configured web llms custom sections value. |
| `web.llms.custom_sections[].content` | `string` | `""` | No | Controls the configured web llms custom sections entries content value. |
| `web.llms.custom_sections[].title` | `string` | `""` | No | Controls the configured web llms custom sections entries title value. |
| `web.llms.include_endpoints` | `bool` | `true` | No | Controls the configured web llms include endpoints value. |
| `web.llms.include_schemas` | `bool` | `false` | No | Controls the configured web llms include schemas value. |
| `web.reports.rate_limit_per_ip_burst` | `int` | `10` | No | Controls the configured web reports rate limit per ip burst value. |
| `web.reports.rate_limit_per_minute` | `int` | `60` | No | Controls the configured web reports rate limit per minute value. |
| `web.robots.allow` | `[]string` | `null` | No | Controls the configured web robots allow value. |
| `web.robots.deny` | `[]string` | `null` | No | Controls the configured web robots deny value. |
| `web.security.expires` | `string` | `"1y"` | No | Controls the configured web security expires value. |
| `web.security.keyservers` | `[]string` | `null` | No | Controls the configured web security keyservers value. |
| `web.security.policy` | `string` | `""` | No | Controls the configured web security policy value. |
| `web.security.report_url` | `string` | `"https://github.com/webappsgo/casspeed/security/advisories/new"` | No | Controls the configured web security report url value. |
| `web.ui.accent` | `string` | `""` | No | Controls the configured web ui accent value. |
| `web.ui.theme` | `string` | `"dark"` | No | Controls the configured web ui theme value. |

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
