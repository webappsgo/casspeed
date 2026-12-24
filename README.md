# CasSpeed

CasSpeed is a self-hosted, privacy-respecting internet speed testing service. It measures download and upload throughput, latency, jitter, and packet loss without advertisements or paid features. Optional analytics can be configured by the server administrator and is sent only when a visitor consents.

[![CI](https://github.com/webappsgo/casspeed/actions/workflows/ci.yml/badge.svg)](https://github.com/webappsgo/casspeed/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/webappsgo/casspeed)](https://github.com/webappsgo/casspeed/releases)
[![License](https://img.shields.io/github/license/webappsgo/casspeed)](LICENSE.md)
[![Documentation](https://readthedocs.org/projects/casapps-casspeed/badge/?version=latest)](https://casapps-casspeed.readthedocs.io)

## About

Run the server on your own infrastructure and test against that server. Anonymous visitors can test without creating an account. Results stay private until their owner creates a share link.

## Features

- Browser tests with live progress and measurements for latency, jitter, packet loss, download, and upload
- Installable progressive web app with offline copies of the public About and Terms pages
- Anonymous testing and registered-user history
- Private device, API-token, and account-security management, including TOTP and passkeys
- Personal-data export and account deletion controls
- Explicitly shared results with PNG and SVG exports
- A command-line client with an interactive terminal interface
- A system-installed agent that records speed measurements from user machines over time
- Optional Tor v3 onion services and I2P eepsite support
- A self-hosted measurement service with no required external test API

## Production

### Docker

The published image is `ghcr.io/casapps/casspeed:latest`. Persist `/config` and `/data`; bind the internal HTTP listener to the Docker bridge for use behind a reverse proxy:

```sh
docker run -d --name casspeed --restart unless-stopped \
  -p 172.17.0.1:64580:80 \
  -v casspeed-config:/config \
  -v casspeed-data:/data \
  ghcr.io/casapps/casspeed:latest
```

The repository also provides `docker/docker-compose.yml`. Review its environment and volume settings before deploying it, then start it with `docker compose -f docker/docker-compose.yml up -d`.

### Server binary

Download the matching `casspeed-{os}-{arch}` release asset and run it in the foreground under your service supervisor. Windows binaries use the `.exe` suffix.

| Platform | Architectures | Server asset | CLI asset | Agent asset |
|---|---|---|---|---|
| Linux | `amd64`, `arm64` | `casspeed-linux-{arch}` | `casspeed-cli-linux-{arch}` | `casspeed-agent-linux-{arch}` |
| macOS | `amd64` (Intel), `arm64` (Apple Silicon) | `casspeed-darwin-{arch}` | `casspeed-cli-darwin-{arch}` | `casspeed-agent-darwin-{arch}` |
| Windows | `amd64`, `arm64` | `casspeed-windows-{arch}.exe` | `casspeed-cli-windows-{arch}.exe` | `casspeed-agent-windows-{arch}.exe` |
| FreeBSD | `amd64`, `arm64` | `casspeed-freebsd-{arch}` | `casspeed-cli-freebsd-{arch}` | `casspeed-agent-freebsd-{arch}` |

For example, install the Linux `amd64` server binary:

```sh
curl -q -LSsf -o casspeed https://github.com/webappsgo/casspeed/releases/latest/download/casspeed-linux-amd64
chmod +x casspeed
sudo install -m 0755 casspeed /usr/local/bin/casspeed
```

On macOS, remove the quarantine attribute after installing: `xattr -d com.apple.quarantine /usr/local/bin/casspeed`. On Windows, download the matching `.exe` and add its directory to `PATH`. On Linux, macOS, and FreeBSD, select the architecture-specific asset, make it executable, and install it in a directory on `PATH`.

### systemd

On Linux systems using systemd, install the service unit and start it:

```sh
sudo casspeed --service --install
```

The installer creates the service account, enables and starts the service. On
systems without a supported service manager, run `casspeed --service --help` to
see the available user service options.

### Docker Compose

The Compose file is [docker/docker-compose.yml](docker/docker-compose.yml). The default listener is bound to `172.17.0.1:64580`; configure a trusted reverse proxy to expose the service and provide HTTPS.

Set `server.public_origin` in the server configuration or at `/server/{admin_path}/url` when activation links need a fixed external origin. The setting rejects paths and requires HTTPS for clearnet hosts. See [URL detection configuration](docs/configuration.md#serverpublic_origin-and-serverurl_detection).

## Client

The `casspeed-cli` client supports the same eight OS and architecture combinations as the server. Release assets are named `casspeed-cli-{os}-{arch}` (with `.exe` on Windows).

```sh
curl -q -LSsf -o casspeed-cli https://github.com/webappsgo/casspeed/releases/latest/download/casspeed-cli-linux-amd64
chmod +x casspeed-cli
sudo install -m 0755 casspeed-cli /usr/local/bin/casspeed-cli
casspeed-cli --help
```

In an interactive terminal, run `casspeed-cli` to open the TUI menu for speed tests, server health, history, sharing, login, API requests, administrator configuration, and updates. Use Tab/Shift+Tab or the arrow keys to move, Enter/Space to select, and Escape to return from a prompt or result. The login prompt masks the token. Use `--format table`, `--format json`, or `--format plain` to choose command output. To run a test directly, specify a server:

```sh
casspeed-cli --server https://YOUR_SERVER test
casspeed-cli --server https://YOUR_SERVER --format json test
casspeed-cli --server https://YOUR_SERVER api GET /api/v1/server/about
```

The `api METHOD PATH [JSON]` command sends authenticated JSON API requests to the configured server for operations without a dedicated CLI command. See the [CLI guide](https://casapps-casspeed.readthedocs.io/en/latest/cli/) for available commands and options.

## Agent

Install `casspeed-agent` directly on each machine you want to monitor. It runs periodic CasSpeed tests and reports per-machine history to the server using an agent credential created in the signed-in user's Agents page. The agent runs as a system service when configured; it is not installed in the server container. See the [Agent guide](https://casapps-casspeed.readthedocs.io/en/latest/agent/) for enrollment, configuration, and service commands.

## Configuration

The server creates its configuration in the operating system's configuration directory. On first run, the one-time administrator setup credential is displayed only on an interactive operator terminal. If no terminal is available, root can rotate the pending credential with `casspeed --maintenance setup-token` from an interactive terminal. Runtime configuration is managed through the server settings and administration interface. See the [configuration guide](https://casapps-casspeed.readthedocs.io/en/latest/configuration/).

Cluster deployments can use `CLUSTER_API_KEY` and `CLUSTER_API_SERVER` for unattended node joins. Stopped nodes are pruned by the primary every minute according to the shared `server.cluster.prune_after` setting (default `1h`; set `0` to disable). See the [configuration guide](https://casapps-casspeed.readthedocs.io/en/latest/configuration/) for key handling and pruning details.

## API

The versioned REST API is rooted at `/api/v1`. The server publishes its OpenAPI document at `/api/v1/server/swagger` and its Swagger UI at `/server/docs/swagger`.

AI agent discovery is available at `/.well-known/llms.txt` and `/llms.txt`; the Streamable HTTP MCP endpoint is `/api/v1/server/mcp`.

| Endpoint | Purpose |
|---|---|
| `GET /server/healthz` | Server health |
| `POST /api/v1/speed-tests` | Start a speed test |
| `GET /api/v1/speed-tests` | List the authenticated user's history |
| `POST /api/v1/speed-tests/{id}/shares` | Explicitly share an owned result |
| `GET /api/v1/shares/{code}` | Read a public shared result |

Unshared results require their originating anonymous browser session or owning account. See the [API guide](https://casapps-casspeed.readthedocs.io/en/latest/api/) for authentication, ownership, and response details.

## Other

Public information and help pages are served below `/server/`. The browser interface includes account, device, token, security, privacy-rights, test-history, per-machine agent history, and administration pages. Read-only GraphQL is available at `/api/v1/server/graphql`, with a browser explorer at `/server/docs/graphql`. The GraphQL and OpenAPI explorers load their assets from the server, without a third-party asset CDN. MCP clients can connect to `/api/v1/server/mcp` using a scoped bearer token. Optional Tor and I2P services have configuration pages under `/server/{admin_path}/network/`; see the [integration guide](https://casapps-casspeed.readthedocs.io/en/latest/integrations/).

See the [translation guide](https://casapps-casspeed.readthedocs.io/en/latest/translating/) to contribute interface translations.

## Disclaimer

CasSpeed measurements are estimates affected by the client device, network path, server capacity, and other traffic. They do not guarantee the performance a service provider delivers. This software is provided "as is" without warranty of any kind. By using it, you acknowledge the following:

- **No warranty:** The project provides no guarantee that the software will meet your needs or operate without interruption.
- **No professional advice:** Measurements and reports are informational and are not professional advice.
- **Third-party services:** If you configure email, DNS, cache, or identity services, their terms and privacy practices apply separately.
- **Security:** The project follows security practices, but no software can be guaranteed free of vulnerabilities.
- **Production use:** Review the configuration, protect credentials, and keep independent backups before deploying it.

## Development

### Prerequisites

- Docker with Buildx
- Make and Git

Go commands run in the `casjaysdev/go:latest` toolchain container. Do not build Go binaries directly on the local machine.

### Build and test

```sh
make build     # Debug server, CLI, and agent binaries for all eight OS/architecture combinations
make test      # CI quality gates, unit tests, coverage, and isolated container smoke checks
make docker    # Build and load the local-platform image; does not push
make release   # Build release artifacts
```

Run the separately started 500,000-connection acceptance check with
`CASPEED_CAPACITY_DURATION=2m bash tests/run_tests.sh capacity`. It is not part
of `make test`; see the [development guide](https://casapps-casspeed.readthedocs.io/en/latest/development/)
for its resource limits and other settings.

See the [development guide](https://casapps-casspeed.readthedocs.io/en/latest/development/) for source layout and contribution workflow.

## License

CasSpeed is distributed under the MIT License. See [LICENSE.md](LICENSE.md).
