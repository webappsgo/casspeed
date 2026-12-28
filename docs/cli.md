# Command-line client

`casspeed-cli` runs a speed test from a terminal or script. It resolves a server from `--server URL`, `CASSPEED_SERVER_PRIMARY`, `DOMAIN` plus `PORT`, the selected config's `server.primary`, advertised cluster nodes, then the compiled public-site URL when one is configured. Every candidate must pass `/api/autodiscover` for this project. In an interactive terminal, starting it without a command opens the TUI. In a non-interactive shell, provide a command; starting without one returns a usage error.

When no server is configured, interactive first-run setup checks the server identity and shows its name and version. If you enter a token, setup checks it at the configured API version and shows its kind; a `401` response reports that the token is invalid. The setup only saves the server and token when you accept the configuration choices.

## Server maintenance commands

The server binary also accepts maintenance operations. `--maintenance backup test [file]` verifies the selected backup without restoring it; when `file` is omitted it selects the newest full backup by its filename. It also verifies the daily and hourly incremental archives when present, including each full base. For encrypted archives, set `CASSPEED_BACKUP_PASSWORD` or run from an interactive terminal to enter the password securely. Encrypted restore also requires `CASSPEED_BACKUP_PASSWORD_NEW` for the future scheduled-backup password. Verification authenticates and extracts each archive in a private temporary directory, then checks its manifest and every content-file checksum. Incremental verification checks its full base and restore applies the delta over that base. Restore stages and installs the archived `config/`, `data/`, and `db/` roots as one rollback-capable operation, preserving live roots if validation or installation fails. Restore requires an interactive terminal to type `RESTORE` after authorization.

Restore authorization follows the server restore policy: first-run restore and root restore are allowed, while the installed service account must authenticate an enabled administrator interactively. Other local users are denied. Typed confirmation is still required after authorization, and non-interactive restore is refused.

After a successful restore, the primary administrator must verify access with a one-time setup token before signing in. A single instance stores only the token hash in `setup_token.txt`; a cluster stores it in shared recovery state. The CLI displays the token once on an interactive terminal. If it cannot display the token, root can rotate it with `--maintenance setup-token`.

Encryption-key rotation uses the same service as the administrator security page. It requires root or the operator token, the typed confirmation `encryption_key`, and a 10–500 character reason. In a terminal, the confirmation and reason can be entered at prompts; non-interactive runs must supply them as flags.

```sh
casspeed --maintenance secret rotate encryption_key --confirm encryption_key --reason "scheduled security rotation"
```

For token authorization, set `CASSPEED_SERVER_TOKEN`. Rotation stages `secrets.yml.new`, re-encrypts stored data, and retains the previous key for 30 days.

```sh
casspeed --maintenance backup test
casspeed --maintenance backup test /path/to/backup.tar.gz.enc
```

The server binary supports manual update checks and installation. `--update branch` selects the server's published release channel; the client follows the channel published by its connected server. A manual update verifies the staged release, preserves the previous binary and pending recovery record, and waits for server readiness before reporting success. Windows service updates restart through the Service Control Manager. For a user-owned installation without a service manager, the command reports that manual startup is still required to complete readiness verification.

```sh
casspeed --update check
casspeed --update yes
casspeed --update branch beta
```

Channels are cumulative: `stable` follows stable releases, `beta` follows beta and stable releases, and `devel` follows rolling devel, beta, and stable releases. The scheduled `update_check` task runs daily at 06:00, applies `server.update.defer_days` to stable and beta releases, and sends update notifications to administrators. Manual checks and installs do not use the defer window.

Successful manual and scheduled checks are stored locally. `casspeed --status` reports the saved result as `available` or `current` only when it is at most 48 hours old and matches the running version; otherwise it reports `unknown` and includes the last successful check time when available. That timestamp uses the CLI language and the machine's timezone (`TZ` when set, otherwise the operating-system timezone). The status command does not contact the release service.

Both binaries provide shell integration without separate completion files. Bash, zsh, fish, PowerShell, and pwsh support completions. `sh`, `dash`, and `ksh` support only `init`, which prints a comment that is safe to evaluate.

The completion scripts ask the running binary for candidates at each completion request. They use the same command and flag definitions as `--help`, offer values for flags and nested commands in either argument order, avoid repeating flags already present, and load named config profiles dynamically. Path-valued options ask the binary for matching files and directories.

```sh
casspeed --shell completions bash
casspeed --shell init zsh
casspeed-cli --shell completions powershell
casspeed-cli --shell init fish
```

```sh
casspeed-cli --help
casspeed-cli --server https://YOUR_SERVER test
casspeed-cli --server https://YOUR_SERVER --format json test
casspeed-cli --server https://YOUR_SERVER health
casspeed-cli --server https://YOUR_SERVER --token-file ./token history
casspeed-cli --server https://YOUR_SERVER login YOUR_TOKEN
casspeed-cli --server https://YOUR_SERVER --update check
casspeed-cli --server https://YOUR_SERVER --update yes
```

`test` reports its latency, download, upload, and save phases to stderr for table and plain output, leaving stdout parseable. JSON output omits those progress lines. The TUI displays the same phase updates in its action status.

Commands are `test`, `health`, `history`, `share TEST_ID`, `login [TOKEN]`, and `api METHOD PATH [JSON]`. The `api` command sends a request to a relative `/api/` path on the configured server, adds bearer authentication and the selected API version, and accepts JSON bodies for mutating methods. It provides CLI access to server API operations that do not have a dedicated command. For example, `casspeed-cli api GET /api/v1/server/about` and `casspeed-cli api PATCH /api/v1/users/settings '{"privacy":{"visibility":"private"}}'`. Paths must remain on the configured server and cannot contain traversal segments. `--user NAME` scopes an `api` resource path under `/api/{api_version}/users/NAME/`; `--user @NAME` explicitly selects user context, while `--user @me` keeps the authenticated user's normal routes. For example, `casspeed-cli --user alice api GET /api/v1/profile` requests `/api/v1/users/alice/profile`. The server still enforces visibility and authorization, and the scoped resource must be supported by the server. Organization context (`+NAME`) is unavailable because this project does not enable organizations. Built-in commands such as `history` remain account-owned and reject `--user`; public speed-test history is not exposed. The `login` command saves a supplied token to the per-user configuration directory. A valid `--token` is persisted only after `/api/{api_version}/server/auth/check` accepts it. An accepted configured token is preserved; a replacement is considered only when the configured token receives `401`, and the new token must also be accepted before saving. A network, server, or other indeterminate check leaves the config unchanged. Tokens use `adm_`, `usr_`, or `org_` followed by 32 base62 characters. Unix config and token files require mode `0600`; Windows config and token files require an ACL granting access only to the current user. Config, token, and runtime directories must be owned by the current user, and the CLI refuses unsafe files. Token lookup order is `--token`, `--token-file`, `CASSPEED_TOKEN`, `auth.token` in the selected config, configured `auth.token_file`, then its standalone `token` file (or the default per-user token file). Supported interface languages are `en`, `es`, `fr`, `it`, `de`, and `ar`; select one with `--lang CODE`.

## Options

| Option | Default | Description |
|---|---|---|
| `--server URL` | `server.primary` or compiled public-site URL | Server base URL; explicit flag/environment values must pass `/api/autodiscover`; configured and compiled candidates are checked before use |
| `--config FILE` | Default `cli.yml` | Load a named profile from the CLI config directory or a specific config file |
| `--lang CODE` | Automatic | Overrides `defaults.lang`; `auto` detects `LC_ALL`, then `LANG`, then English |
| `--shell ACTION [SHELL]` | — | Print built-in completions or an init command for bash, zsh, fish, PowerShell, or pwsh; sh, dash, and ksh init is a safe no-op |
| `--debug` | Off | Print request diagnostics to stderr |
| `--color MODE` | `auto` | Overrides `CASSPEED_OUTPUT_COLOR` and `output.color`; accepts `auto` or any truthy/falsy value; `NO_COLOR` disables color unconditionally |
| `--token TOKEN` | None | API bearer token |
| `--token-file FILE` | None | Read the bearer token from a permission-restricted file |
| `--user NAME` | Authenticated account | Select URL-scoped user resources for `api`; `@NAME` forces user context and `+NAME` is rejected |
| `--format FORMAT` | `table` | Overrides `CASSPEED_OUTPUT_FORMAT` and `output.format`; select `table`, `json`, or `plain` |
| `--update [ACTION]` | Automatic check; bare option means `yes` | `check` reports the available release; `yes` requests an update |
| `-h`, `--help` | — | Show usage and exit |
| `-v`, `--version` | — | Show build version and exit |

Server resolution order is `--server`, `CASSPEED_SERVER_PRIMARY`, `DOMAIN` plus `PORT`, `server.primary`, cluster nodes, then the compiled `OfficialSite` URL when set. Each candidate must pass `/api/autodiscover` for this project identity; HTTPS is required except for localhost. Explicit flag or environment candidates that fail validation are rejected. Invalid configured and compiled candidates are skipped. The compiled public-site URL is never saved to `cli.yml` merely because it was selected; the setup wizard may offer to save it. When no candidate works, an interactive first run opens the setup wizard; non-interactive use exits with an error naming `--server`. An interactive first run uses a full-screen setup wizard at 40 or more terminal columns and a plain inline wizard on smaller or dumb terminals. Both ask for a server URL, optional hidden API token, and configuration/default-server choices, and check server identity and token validity before saving. The API version comes from `server.api_version`, then `v1`; it controls speed-test, health-discovery, and transfer routes. For output settings, explicit flags override environment variables, which override config values and defaults. `--lang` overrides `defaults.lang`; automatic language detection uses `LC_ALL`, then `LANG`, then English. The other application-specific client environment settings are `CASSPEED_SERVER_TIMEOUT`, `CASSPEED_TOKEN`, `CASSPEED_OUTPUT_FORMAT`, `CASSPEED_OUTPUT_COLOR`, `CASSPEED_OUTPUT_EMOJI`, and `CASSPEED_DEBUG`. `NO_COLOR` disables color unconditionally; `TERM=dumb` suppresses emojis. On startup, the CLI creates user-scope config, data, cache, and log directories with private permissions. It creates a default config with the documented settings for the default or named in-scope profile without replacing an existing file. Relative profiles resolve beneath the CLI config directory; `~/...` expands to the invoking user's home directory. A specified config outside the user config directory must already exist. Config and token files must be private: mode `0600` on Unix and a current-user-only ACL on Windows.

Server administrator configuration changes use the authenticated server API and require an `adm_` token. They are written by the server's DB-first settings synchronization path; the CLI never edits a local server config file. The currently supported keys are `server.port`, `server.mode`, `test.max_threads`, `test.default_duration`, `test.max_concurrent`, and `branding.title`, `branding.tagline`, `branding.description`, `branding.logo`, `branding.favicon`, `branding.theme`, and `branding.accent_color`. Other keys are rejected until the server exposes a matching settings API.

```sh
casspeed-cli --admin server config set server.mode production
casspeed-cli --admin server config set branding.title "My Server"
```


At startup, the CLI refreshes `server.cluster` from the versioned health response. It only uses URLs listed in `cluster.nodes`; `cluster.primary` changes their order only when it is also in that advertised list. `/api/autodiscover` is not used for cluster discovery. Requests retry according to `server.retry` and `server.retry_delay`; after connection failures or exhausted server errors, the CLI tries the configured primary and then each discovered node in order. Authentication and other client errors are returned without failover. The first responding node is preferred for the rest of the invocation. If the configured primary remains unavailable for more than five minutes and a discovered node is still responding, the CLI saves that node as `server.primary`; the old primary remains in `server.cluster` for later recovery.

Starting without a command follows automatic display detection. The static client opens the TUI in an interactive terminal; a display-only session needs the separate GUI build, and the static build reports `gui_unavailable` if `display.mode: gui` is forced. SSH and Mosh sessions use the TUI when a terminal is available. Set `display.mode` to `auto`, `tui`, or `gui` in `cli.yml`; there is no UI-mode flag. The TUI menu covers speed test, health, history, share, login, API requests, admin server-config updates, and CLI updates; Tab/Shift+Tab or the arrow keys move focus, Enter/Space selects, and Escape returns from prompts or results. The API menu action accepts a method and `/api/` path. The login prompt masks the token. Resize terminals narrower than 40 columns or shorter than 8 rows before using the menu. A non-interactive invocation must provide a command. The global options go before the command. `login TOKEN` is equivalent to `login --token TOKEN`; it saves the token for later commands. `history` and `share TEST_ID` need an authenticated user token. Shell completions are built in: use `casspeed-cli --shell completions SHELL` or `casspeed-cli --shell init SHELL`; bash, zsh, fish, PowerShell, and pwsh have completions, while sh, dash, and ksh receive a safe no-op init line.

Unshared speed-test results remain private to the originating anonymous session or owning account. `share TEST_ID` explicitly creates a public share for an authenticated result. See the [API guide](api.md) for ownership and sharing behavior.

## Updating the CLI

The CLI checks `/api/autodiscover` on each invocation. `--update check` reports the release for the current operating system and architecture without installing it. When an update is available during a normal interactive invocation, the CLI asks before installing it. `--update yes` explicitly approves installation without a prompt; bare `--update` has the same effect. In a non-interactive shell, `update.auto: true` enables silent installation; otherwise the command continues without changing the binary.

Updates are downloaded from the configured server over HTTPS (HTTP is accepted only for loopback development servers), optionally with the saved bearer token. The CLI verifies the downloaded file against the server's published SHA-256 checksum and stages it at `${TMPDIR:-$HOME/.local/tmp}/casapps/casspeed/runs/{run-id}/cli.update.tmp`. It atomically replaces the installed binary on Unix systems and uses a Windows sidecar swap on Windows, then starts the new version with the original arguments. If the install location is not writable, move the binary to a writable location or ask an administrator to update it. On Windows, the running binary is renamed to a `.old` sidecar and scheduled for removal at reboot before the new version is started. Stable releases use numeric SemVer, beta releases use `YYYYMMDDHHMMSS-beta` timestamps, and devel releases compare seven-character commit IDs for exact inequality.

The `update.auto` setting defaults to `false`:

```yaml
update:
  auto: false
```

When a request returns `401 TOKEN_INVALID` (a revoked, expired, or unknown bearer token) or `401 TOKEN_EXPIRED` (a browser session or one-shot link), the CLI prints a re-login instruction and exits with code `77`. It clears the token from the selected config, its standalone token file, the default token file, and any explicitly selected `--token-file` so later invocations do not reuse the rejected credential.

The default configuration file is `~/.config/casapps/casspeed/cli.yml`; the CLI follows the release channel published by the server and has no channel setting. If the installed CLI and published release use different channels, the published release is treated as an update; a cross-channel `cli_min_version` also requires an update. CLI update audit events are appended to `~/.local/log/casapps/casspeed/cli.log` and printed to stderr. If the server's `cli_min_version` is newer than the running CLI, ordinary commands stop until a compatible release is installed; use `--update yes` or ask the operator to publish a release meeting the required minimum.
