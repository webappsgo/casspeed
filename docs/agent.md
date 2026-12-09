# CasSpeed Agent

The Agent component is enabled for CasSpeed. A user installs an agent on a
machine they own; it periodically measures that machine's network connection,
reports system metrics to CasSpeed, and provides a private per-machine history
in the account dashboard. An admin-scoped agent is also available for server
infrastructure monitoring. Organization agents are not enabled.

Agent credentials are scoped to their owner. User credentials use `usr_` and
admin credentials use `adm_`, each with `scope=agent`. Agent credentials can
register, heartbeat, and report only through their matching agent routes. They
cannot read account data or call server administration routes. The server
stores only the token hash; the enrollment token is shown once and can be
revoked independently.

## Enrollment

Create an agent in the account's Agents page and copy the generated enrollment
command. On the target machine, run the command or pipe the token to standard
input:

```sh
printf '%s\n' 'usr_TOKEN' | casspeed-agent --server https://speed.example --token-file -
```

The agent refuses tokens in process arguments. A token file must be a regular,
non-symlink file that is not accessible by group or other users. Standard input
is read as one line. After registration, the agent writes `agent.yml` with
owner-only permissions and stores a hash of the credential in its private
registration marker. A root/admin enrollment installs and starts the system
service; an unprivileged enrollment runs in the foreground until installed as
a user service.

User agents use these routes:

| Method and route | Purpose |
| --- | --- |
| `GET/POST /api/v1/users/agents` | List agents or create an enrollment token |
| `GET/PATCH/DELETE /api/v1/users/agents/{name}` | View, edit, or remove an owned agent |
| `POST /api/v1/users/agents/{name}/token` | Regenerate the agent credential |
| `GET /api/v1/users/agents/{name}/metrics` | Read private, paginated history |
| `POST /api/v1/users/agents/register` | Complete one-time registration |
| `POST /api/v1/users/agents/heartbeat` | Refresh liveness and agent version |
| `GET /api/v1/users/agents/policy?after_seq={n}` | Poll signed instructions after a sequence; currently returns an empty list because CasSpeed defines no agent instruction types |
| `POST /api/v1/users/agents/report` | Submit metric samples |
| `GET /api/v1/users/agents/agent/binaries/casspeed-agent-{os}-{arch}` | Download the matching agent update binary |

Admin agents use the same operations below
`/api/v1/server/{admin_path}/agents`. The machine-only binary route is
`GET /api/v1/server/{admin_path}/agents/agent/binaries/casspeed-agent-{os}-{arch}`.
Agent tokens have access only to
registration, heartbeat, policy polling, report, and the binary-download route. Account
management routes require an account credential and enforce owner scope.

## Collection and reports

The default collection interval is 60 seconds. Each cycle uses the public
speed-test API to measure download and upload throughput, latency, jitter, and
packet loss. It also reads CPU and memory use, disk use, network byte counters,
and load averages where the operating system exposes them. Unsupported host
metrics are omitted rather than sent as fabricated zeros.

Each report sample contains an RFC 3339 UTC `recorded_at`, supported fields
from the standard `agent_metrics` schema, and these numeric `custom_metrics`:
`download_mbps`, `upload_mbps`, `ping_ms`, `jitter_ms`, and `packet_loss`.
Samples are sent oldest first in batches no larger than `collection.batch_size`
(default 100). If the server is unavailable, an owner-only local buffer retains
up to `collection.buffer_size` samples (default 1,000), dropping the oldest
when full. On graceful SIGINT/SIGTERM shutdown, it makes a final bounded flush;
samples remain buffered when delivery fails. A heartbeat is sent every 30
seconds. The server derives status from heartbeats and reports: online within
90 seconds, otherwise offline.

At the configured health interval, the agent independently polls its owner's
`policy` route with `after_seq=0`, even when health reporting is disabled.
CasSpeed currently returns an empty instruction list because `IDEA.md` defines
no agent instruction types; the agent rejects any unexpected instruction
rather than applying it.

The speed-test session uses its own HTTP cookie jar for the originating
anonymous test session. The agent bearer credential is not sent to the
speed-test start, transfer, or status endpoints.

## Machine history and alerts

The account's Agents page summarizes online, offline, and pending machines.
Each machine page shows connection details, the latest CPU, memory, disk,
network, and load measurements, plus a chronological speed chart and the
underlying measurement table. Users can edit the machine name and tags,
regenerate its credential, or remove it with its history.

The owner receives a WebUI notification when a machine first registers, comes
back after being offline, or transitions to offline. Server administrators
also receive connection and disconnection notifications for managed agents;
user-agent alerts identify the owning account. Agent status is derived from
server-side heartbeat and report timestamps, so the agent cannot claim to be
online or offline itself.

## Configuration and operations

The agent reads `agent.yml` from the platform agent configuration directory.
`--config`, `--data`, and `--log` override the corresponding directories.
`--server` overrides `server.primary`. CLI flags take precedence over
environment variables, which take precedence over `agent.yml`.

Agent logs use timestamped plain text on the console and in `agent.log`, with
`logging.level` defaulting to `info`. The log file defaults to the agent log
directory and rotates weekly at 50 MB; `logging.file`, `logging.rotate`, and
`logging.keep` control its path and retention.

The complete environment variable allowlist is:

| Variable | Configuration key |
| --- | --- |
| `CASSPEED_AGENT_SERVER_PRIMARY` | `server.primary` |
| `CASSPEED_AGENT_TOKEN` | `auth.token` |
| `DOMAIN` | Fallback server host or full URL when `CASSPEED_AGENT_SERVER_PRIMARY` is unset |
| `PORT` | Port appended to a host supplied through `DOMAIN`; port 80 selects HTTP |
| `TOKEN` | Fallback for `auth.token` when `CASSPEED_AGENT_TOKEN` is unset |
| `CASSPEED_AGENT_HOSTNAME` | `identity.hostname` |
| `CASSPEED_AGENT_COLLECTION_INTERVAL` | `collection.interval` |
| `CASSPEED_OUTPUT_COLOR` | `output.color` |
| `CASSPEED_OUTPUT_EMOJI` | `output.emoji` |
| `CASSPEED_DEBUG` | `debug` |

The agent checks every selected server against `/api/autodiscover` and accepts
only a successful CasSpeed discovery response. `DOMAIN`, `PORT`, and token
values are used for the current run and are never written to `agent.yml`. No
other environment variable names configure the agent.

`--color` accepts `auto` or any shared truthy/falsy value. A non-empty
`NO_COLOR` always disables color; terminal capability and `TERM=dumb` rules
still apply. `--color` changes ANSI color only and does not enable emojis.

Useful commands:

```sh
casspeed-agent --help
casspeed-agent status
casspeed-agent test
casspeed-agent --service install
casspeed-agent --update check
```

Agent updates are checked on startup, reconnect, and every six hours by
default. `update.auto` defaults to `false`: the agent reports an available
version and installs nothing. With `update.auto: true`, it downloads the
authenticated platform binary, verifies its SHA-256 from autodiscover, flushes
the offline buffer, atomically replaces the installed binary, and exits with
code 75 for the service manager to restart it. `--update yes` explicitly runs
that update flow; `--update check` only reports availability.

The agent reads cluster primary and nodes from the versioned server health
response, updates `server.primary` and `server.cluster`, tries nodes in order
when a connection fails, and checks the primary on subsequent requests so it
switches back when the primary recovers.
