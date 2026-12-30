# Development

CasSpeed is a Go project. Docker, Make, and Git are required; the supported Go toolchain runs in the `casjaysdev/go:latest` container.

## Build and validate

```sh
make build       # debug server, CLI, and agent binaries for all eight platforms
make test        # vet, static analysis, vulnerability and shell checks, coverage, and container smoke tests
make docker      # build and load the local-platform image; does not push
make release     # release artifacts for supported platforms
```

`make test` runs generated API snapshot checks, Go vet, Staticcheck, govulncheck, shell checks, Go tests with coverage (a 30-minute per-package timeout), and the isolated basic smoke suite. Temporary coverage output is removed when the suite exits. `make docker` uses Buildx to build and load the current local platform as `ghcr.io/casapps/casspeed:latest`, then verifies its required runtime tools and Tor health; it does not push an image.

Set `CASSPEED_TEST_GEOIP_UPSTREAM=1` on `make test` to additionally download and validate all four current GeoIP upstream databases. This opt-in integration check needs network access and may download large database files; routine tests remain offline.

The basic smoke suite builds the local-platform server and CLI in the Go toolchain container, then starts the server in Alpine with isolated config, data, and log directories. It checks health representations, public pages and local documentation assets, speed-test upload/download, sharing and image exports, first-run administrator setup, operator-token authentication, the dedicated service account and process UID, and CLI health/error/speed-test commands. Setup credentials and runtime files stay inside the disposable test directory. On public-page, setup, or CLI smoke failures, the runner prints recent server logs after redacting setup-token lines and recognized API tokens. `tests/incus.sh [systemd|openrc|all]` is the explicit full-OS tier; run it separately when validating service installation and init-system behavior. It requires Incus and Docker. `CASPEED_INCUS_CPUS`, `CASPEED_INCUS_MEM`, `CASPEED_INCUS_CPU_PRIORITY`, `CASPEED_INCUS_OP_TIMEOUT`, `CASPEED_INCUS_INSTALL_TIMEOUT`, and `CASPEED_INCUS_RUN_TIMEOUT` set container resources and operation ceilings. `CASPEED_GO_CACHE`, `CASPEED_GO_BUILD`, and `BINDIR` override the Incus tier's module cache, Go build cache, and binary output directory. `CASPEED_VERSION` overrides its build version; `CASPEED_OFFICIAL_SITE` supplies the site value when `site.txt` is absent. `CASPEED_TOR_WAIT` and `CASPEED_I2P_WAIT` bound overlay bootstrap checks; set `REQUIRE_OVERLAY=1` to fail when either enabled overlay does not bootstrap.

`bash tests/run_tests.sh` runs the basic Docker smoke suite directly; `bash tests/run_tests.sh capacity` selects the separate capacity acceptance check. The smoke runner accepts `DOCKER_MEM`, `DOCKER_CPUS`, `DOCKER_CPU_SHARES`, and `DOCKER_TIMEOUT` for the build and test containers; `GO_CACHE`, `GO_BUILD`, and `BIN_DIR` override module-cache, build-cache, and binary output paths under the project-scoped temporary root by default. `VERSION` and `OFFICIAL_SITE` override build metadata for that run.

Run `bash tests/database_compatibility.sh` after changing a database driver, schema, or date/time mapping. It starts disposable local PostgreSQL, MySQL, MariaDB, MSSQL, and libSQL containers, checks the schema mappings and 64-bit timestamp boundary round trips, then removes the containers and private temporary data. The quarterly host-run CI job invokes this script without configured secrets; it is intentionally separate from `make test` and the Makefile targets.

Remote database startup upgrades legacy `app_secrets.updated_at` and `app_secret_revocations.revoked_at` columns to text without SQL defaults, preserving their UTC timestamps.

`tests/e2e.sh` runs the standalone browser suite on demand. It starts an isolated server and headless Chromium on a private Docker network, exercises public and authenticated page workflows, and stores failure artifacts under the project-scoped run directory. Chromium accepts the ephemeral certificate used by the E2E-only local TLS proxy so secure-context features such as service workers can be tested. Its fixture raises general read/write, global, and authentication request ceilings in the E2E fixture configuration so independent browser flows do not exhaust one another's shared test-client budget; rate-limit behavior is covered separately. Docker access is required; the script reports a clear prerequisite error if Docker is unavailable. Use this suite when changing server-rendered pages, navigation, forms, or responsive behavior. `CASSPEED_E2E_TEST_REGEX` accepts a Go test regular expression to filter tests while debugging, for example `CASSPEED_E2E_TEST_REGEX='TestFullBrowserAdmin' bash tests/e2e.sh`. `CASSPEED_E2E_PAGE_FILTER` accepts comma-separated page paths, including a final `{id}` segment, and filters public, admin, and user inventories together; for example, `/server/administration/agents,/server/administration/agents/{id},/users/agents,/users/agents/{id}` checks both agent dashboards and their detail pages. The registered-page accessibility matrix can be divided into 16 complete shards with `CASSPEED_E2E_TEST_REGEX='^TestRegisteredPagesMeetAccessibilityAndLayoutContract$' CASSPEED_E2E_PAGE_SHARD=1/16 bash tests/e2e.sh`; run the same command for each shard from `2/16` through `16/16` to cover every registered page, theme, and viewport.

The E2E script also accepts `CASSPEED_E2E_TIMEOUT` (runner timeout in seconds), `CASSPEED_E2E_CHROMEDP_IMAGE`, `CASSPEED_E2E_CHROME_MEM`, `CASSPEED_E2E_CHROME_CPUS`, `CASSPEED_E2E_DOCKER_MEM`, `CASSPEED_E2E_DOCKER_CPUS`, `CASSPEED_E2E_DOCKER_CPU_SHARES`, `CASSPEED_E2E_GO_CACHE`, and `CASSPEED_E2E_GO_BUILD`. The Go test process has a 100-minute deadline and the registered-page browser context has a 90-minute deadline so the complete accessibility matrix can finish; the outer runner timeout defaults to 115 minutes and can be shortened with `CASSPEED_E2E_TIMEOUT`. Set `CASSPEED_E2E_KEEP_ARTIFACTS=1` to retain server logs, screenshots, and HTML captures after a failed run. These settings change only the local test containers, retained artifacts, and cache locations.

The explicit 500,000-connection acceptance check is separate from `make test`. Run it with `CASPEED_CAPACITY_DURATION=2m bash tests/run_tests.sh capacity`. It opens at least 500,000 real HTTP/1.1 keep-alive connections to `/server/healthz`, verifies an initial request and staggered follow-up requests on every connection, and holds the full connection count for the selected duration. It uses an isolated Docker bridge, one server container, and client containers capped at 25,000 connections each. All clients synchronize at a start barrier before the hold duration begins. Its temporary server configuration sets the active-request ceiling to 64 and disables read, health, and global rate limits for the synthetic request volume; it does not change production defaults or routine tests. `CASPEED_CAPACITY_RUN_TIMEOUT` bounds setup and execution, `CASPEED_CAPACITY_IMAGE` selects the server image, and `CASPEED_CAPACITY_CONNECTIONS`, `CASPEED_CAPACITY_IDLE_TIMEOUT`, and `CASPEED_CAPACITY_REQUEST_INTERVAL` override defaults. The runner sets container file-descriptor limits and does not change local machine limits.

Use the repository's test/lint wrapper for direct test and lint commands. Run formatting in the project toolchain container. Do not run Go builds or binaries directly on the same machine.

The server keeps an in-memory in-flight guard for state-changing POST requests. It keys a request by the session (or owner cookie, or anonymous client address), method, path, and request-body hash. A duplicate arriving while the first request is running waits and receives the same response without running the action again; the key expires five seconds after completion, and nothing is persisted or retained across restarts. Successful browser POSTs use Post/Redirect/Get so refreshing the result cannot repeat the action. The documented contact review/edit, MFA and passkey enrollment, and setup-token steps render their next step directly. `app.js` blocks repeat form submissions without disabling the submitter, shows its configured loading text and busy state, preserves button width, and resets forms restored from the back/forward cache. Custom JavaScript actions use real POST forms and return the busy state to idle after a retryable failure.

## Run the application locally in a container

Build the local-platform image, then start it with private persistent Docker volumes:

```sh
HOST_PORT="$(__random_port)"
make docker
docker run --rm --detach --name casspeed-development \
  -p "172.17.0.1:${HOST_PORT}:80" \
  -v casspeed-development-config:/config \
  -v casspeed-development-data:/data \
  -e MODE=development -e DEBUG=true \
  ghcr.io/casapps/casspeed:latest
printf 'Open http://172.17.0.1:%s\n' "$HOST_PORT"
```

`__random_port` selects an unused host port in the documented range. The Docker bridge address limits the published port to the bridge interface; production deployments should use HTTPS through a trusted reverse proxy.

## Source layout

- `src/`: server, CLI, configuration, auth, storage, and supporting packages
- `src/server/template/` and `src/server/static/`: embedded web templates and assets
- `docker/`: production and development container definitions
- `docs/`: MkDocs and Read the Docs content only
- `tests/`: test and isolated-environment scripts

Runtime databases and logs belong in the configured runtime directories. Build products, test outputs, and disposable run data stay under `${TMPDIR:-$HOME/.local/tmp}/{project_org}/{internal_name}/`; debug binaries go to `go/bin/`, releases to `go/release/`, and run data to `runs/{run-id}/`. Go module and build caches are shared at `go/mod/` and `go/build/` under that same root.

## Contribution workflow

Read `AI.md`, `IDEA.md`, and applicable project rules before making changes. Update user documentation with behavior changes. Run the relevant test and lint gates, review the full diff, and document every changed file in `.git/COMMIT_MESS` before using the repository's `gitcommit` workflow. CI runs on GitHub Actions and the other configured providers.
