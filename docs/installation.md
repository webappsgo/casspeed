# Installation

CasSpeed is available as a Docker image and as server and CLI binaries. Pick one installation method and keep runtime configuration and data in persistent storage.

## Docker Compose

The production Compose file runs the server with a Valkey cache. It publishes HTTP on the Docker bridge address `172.17.0.1:64580`, intended for a reverse proxy on the same machine. Configure HTTPS at that proxy and restrict direct access to the bridge listener.

```sh
docker compose -f docker/docker-compose.yml pull
docker compose -f docker/docker-compose.yml up -d
docker compose -f docker/docker-compose.yml ps
```

Compose volume paths are relative to `docker/`. Keep `docker/volumes/config` and `docker/volumes/data` persistent and protected; the data volume also contains the Valkey store. Back up the config and data volumes together. For development, use `docker/docker-compose.dev.yml`; it runs the `:devel` image in development mode. The test Compose file is reserved for automated tests.

## All-in-One Docker image

The All-in-One image runs CasSpeed, PostgreSQL, and Valkey in one Debian container. PostgreSQL and Valkey communicate over Unix sockets and are not exposed as network ports. The Compose file publishes the web server on `172.17.0.1:64580` for a local reverse proxy.

```sh
docker compose -f docker/all-in-one.yml pull
docker compose -f docker/all-in-one.yml up -d
docker compose -f docker/all-in-one.yml ps
```

The Compose file's relative volumes resolve beside the file under `docker/volumes/`. Keep both config and data persistent and protected, and back them up together. On first initialization, the container creates a random PostgreSQL password unless `DB_PASSWORD` is provided. It stores the active password in `docker/volumes/data/db/postgres/app-password` with mode `0600`; later changes to `DB_PASSWORD` do not rotate the initialized database credential. To rotate it, change the PostgreSQL role and the stored password together using an authenticated database session.

Build the image locally from the repository root with `docker build -t ghcr.io/casapps/casspeed:latest-aio -f docker/Dockerfile.aio .`.

## Server and CLI binaries

Download the matching server asset and, optionally, the CLI asset from [GitHub Releases](https://github.com/webappsgo/casspeed/releases). Names include the operating system and architecture:

| Platform | Architectures | Server asset | CLI asset | Agent asset |
|---|---|---|---|---|
| Linux | `amd64`, `arm64` | `casspeed-linux-{arch}` | `casspeed-cli-linux-{arch}` | `casspeed-agent-linux-{arch}` |
| macOS | `amd64`, `arm64` | `casspeed-darwin-{arch}` | `casspeed-cli-darwin-{arch}` | `casspeed-agent-darwin-{arch}` |
| Windows | `amd64`, `arm64` | `casspeed-windows-{arch}.exe` | `casspeed-cli-windows-{arch}.exe` | `casspeed-agent-windows-{arch}.exe` |
| FreeBSD | `amd64`, `arm64` | `casspeed-freebsd-{arch}` | `casspeed-cli-freebsd-{arch}` | `casspeed-agent-freebsd-{arch}` |

On Linux or FreeBSD, install the server binary and install it as a service:

```sh
chmod 0755 casspeed
sudo install -m 0755 casspeed /usr/local/bin/casspeed
sudo casspeed --service --install
```

The service manager runs the server in the foreground and owns its lifecycle. On a first start with an interactive operator terminal, the server displays the one-time setup credential once. A service manager normally has no interactive terminal, so after startup run `sudo casspeed --maintenance setup-token` from an interactive terminal to rotate and display the pending credential. The command requires root and a TTY; store the displayed credential securely. Use `casspeed --help`, `casspeed --service --help`, and `casspeed --maintenance --help` for the commands available on your platform. Manual starts can detach with `casspeed --daemon` or `server.daemonize: true`; the server re-executes before binding listeners, while service starts and containers stay in the foreground under their supervisor.

Service installation asks before requesting administrator access. If escalation is unavailable or declined, installation uses a supported per-user service manager; Linux hosts without a user systemd manager and BSD platforms report that no user service is available and leave the server ready for manual startup. Managing an installed system service requires administrator access. Windows installs SCM restart-on-failure actions so an unexpected service exit, including a failed recovery relaunch, is restarted by Windows. Unix escalation tries the detected `sudo`, `doas`, and graphical `pkexec`/`osascript` paths in platform order, then uses `su` only as a post-consent terminal fallback where supported. Windows requests UAC elevation, waits for the elevated process, and returns its exit status; the `runas` fallback is used only when UAC cannot launch the child, never after a completed child returns an error.

Install the CLI separately if needed:

```sh
chmod 0755 casspeed-cli
sudo install -m 0755 casspeed-cli /usr/local/bin/casspeed-cli
casspeed-cli --help
```

The CLI can connect to a self-hosted server and run tests, inspect health, and access authenticated history. See the [CLI reference](cli.md).

### Agent

Install `casspeed-agent` directly on a machine from the matching release asset. Create an agent in the signed-in user's Agents page, then use its one-time enrollment command on that machine. The agent runs periodic speed tests and submits private, per-machine history to the server. See the [Agent guide](agent.md) for enrollment, credentials, service installation, and supported commands.

## First-run setup

Open the server address in a browser and follow the administrator setup page using the one-time setup credential. The wizard creates the initial administrator API token and displays it once. Store it in a password manager. The operator token and generated secrets are stored in the private configuration directory with restrictive permissions.

The web app includes an installable PWA manifest and an HTTPS service worker. Offline copies are limited to anonymous About and Terms pages; see [PWA behavior](pwa.md). The rest of the site remains server-rendered and usable when the worker is unavailable.

## Build from source

Docker with Buildx, Make, and Git are required. The project uses the `casjaysdev/go:latest` toolchain image for Go commands.

```sh
git clone https://github.com/webappsgo/casspeed.git
cd casspeed
make build
```

Debug builds go to `go/bin/` and release artifacts go to `go/release/` under the project-scoped temporary root `${TMPDIR:-$HOME/.local/tmp}/{project_org}/{internal_name}/`. Build output stays outside the checkout. See [Development](development.md) for the project toolchain and verification commands.
