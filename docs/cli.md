# Command-line client

`casspeed-cli` runs a speed test from a terminal or script. In an interactive terminal, starting it without a command opens the TUI. In a non-interactive shell, it runs a speed test.

## Server maintenance commands

The server binary also accepts maintenance operations. `--maintenance backup test [file]` verifies the selected backup without restoring it; when `file` is omitted it selects the newest full backup by its filename. For an encrypted archive, set `CASSPEED_BACKUP_PASSWORD` or run from an interactive terminal to enter the password securely. Verification authenticates and extracts the archive in a private temporary directory, then checks its manifest and every content-file checksum. The current CLI test command verifies one full archive; daily/hourly incremental and base-pair verification remains incomplete.

```sh
casspeed --maintenance backup test
casspeed --maintenance backup test /path/to/backup.tar.gz.enc
```

```sh
casspeed-cli --help
casspeed-cli --server https://speed.example.org test
casspeed-cli --server https://speed.example.org --output json test
casspeed-cli --server https://speed.example.org health
casspeed-cli --server https://speed.example.org --token-file ./token history
casspeed-cli --server https://speed.example.org login YOUR_TOKEN
casspeed-cli --server https://speed.example.org --update check
casspeed-cli --server https://speed.example.org --update yes
```

Commands are `test`, `health`, `history`, `share TEST_ID`, and `login [TOKEN]`. The `login` command saves a supplied token to the per-user configuration directory with mode `0600`; token files with group or world permissions are rejected. Token lookup order is `--token`, `--token-file`, `CASSPEED_TOKEN`, then the saved per-user token. Supported interface languages are `en`, `es`, `fr`, `de`, `it`, and `ar`; select one with `--lang CODE`.

## Options

| Option | Default | Description |
|---|---|---|
| `--server URL` | `http://localhost:64580` | Server base URL; it must be an absolute HTTP or HTTPS URL |
| `--lang CODE` | Automatic | Output and request language; otherwise the client uses `LC_ALL`, then `LANG` |
| `--token TOKEN` | None | API bearer token |
| `--token-file FILE` | None | Read the bearer token from a permission-restricted file |
| `--output FORMAT` | `table` | Select `table` or `json` output |
| `--update ACTION` | Automatic check | `check` reports the available release; `yes` requests an update |
| `-h`, `--help` | — | Show usage and exit |
| `-v`, `--version` | — | Show build version and exit |

Starting without a command opens the TUI when run from an interactive terminal; in a non-interactive shell it runs `test`. The global options go before the command. `login TOKEN` is equivalent to `login --token TOKEN`; it saves the token for later commands. `history` and `share TEST_ID` need an authenticated user token.

Unshared speed-test results remain private to the originating anonymous session or owning account. `share TEST_ID` explicitly creates a public share for an authenticated result. See the [API guide](api.md) for ownership and sharing behavior.

## Updating the CLI

The CLI checks `/api/autodiscover` on each invocation. `--update check` reports the release for the current operating system and architecture without installing it. When an update is available during a normal interactive invocation, the CLI asks before installing it. `--update yes` explicitly approves installation without a prompt. In a non-interactive shell, `update.auto: true` enables silent installation; otherwise the command continues without changing the binary.

Updates are downloaded from the configured server over HTTPS (HTTP is accepted only for loopback development servers), optionally with the saved bearer token. The CLI verifies the downloaded file against the server's published SHA-256 checksum and stages it at `${TMPDIR:-$HOME/.local/tmp}/casapps/casspeed/runs/{run-id}/cli.update.tmp`. It atomically replaces the installed binary on Unix systems and uses a Windows sidecar swap on Windows, then starts the new version with the original arguments. If the install location is not writable, move the binary to a writable location or ask an administrator to update it. On Windows, the running binary is renamed to a `.old` sidecar and scheduled for removal at reboot before the new version is started. Stable releases use numeric SemVer, beta releases use `YYYYMMDDHHMMSS-beta` timestamps, and devel releases compare seven-character commit IDs for exact inequality.

The `update.auto` setting defaults to `false`:

```yaml
update:
  auto: false
  check_interval: per_invocation
```

The default configuration file is `~/.config/casapps/casspeed/cli.yml`; the CLI follows the release channel published by the server and has no channel setting. CLI update audit events are appended to `~/.local/log/casapps/casspeed/cli.log` and printed to stderr. If the server's `cli_min_version` is newer than the running CLI, ordinary commands stop until a compatible release is installed; use `--update yes` or ask the operator to publish a release meeting the required minimum.
