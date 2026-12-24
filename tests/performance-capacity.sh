#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612010002-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Tuesday, December 1, 2026 14:00 EST
# @@File             :  performance-capacity.sh
# @@Description      :  Run the isolated 500,000-connection acceptance check
# @@Changelog        :  Shard capacity clients across an isolated bridge network
# @@TODO             :  None
# @@Other            :  Requires an explicit CASPEED_CAPACITY_DURATION
# @@Resource         :  Docker, casjaysdev/go:latest
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612010002-git"
RUN_USER="${USER:-$(id -un)}"
SET_UID="${UID}"
SCRIPT_SRC_DIR="$(cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)"
export APPNAME VERSION RUN_USER SET_UID
set -euo pipefail

if [ -z "${CASPEED_CAPACITY_DURATION:-}" ]; then
  echo "ERROR: set CASPEED_CAPACITY_DURATION to an explicit hold duration" >&2
  exit 64
fi
if ! command -v docker >/dev/null 2>&1 || ! command -v timeout >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: docker, timeout, and openssl are required for the capacity check" >&2
  exit 69
fi

PROJECT_ROOT="$(cd -- "$SCRIPT_SRC_DIR/.." && pwd -P)"
PROJECT_NAME="$(awk -F: '$1 == "project_name" {gsub(/[[:space:]]/, "", $2); print $2}' "$PROJECT_ROOT/IDEA.md")"
PROJECT_ORG="$(awk -F: '$1 == "project_org" {gsub(/[[:space:]]/, "", $2); print $2}' "$PROJECT_ROOT/IDEA.md")"
INTERNAL_NAME="$(awk -F: '$1 == "internal_name" {gsub(/[[:space:]]/, "", $2); print $2}' "$PROJECT_ROOT/IDEA.md")"
if [ -z "$PROJECT_NAME" ] || [ -z "$PROJECT_ORG" ] || [ -z "$INTERNAL_NAME" ]; then
  echo "ERROR: IDEA.md must define project_name, project_org, and internal_name" >&2
  exit 1
fi

TASK_TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="$TASK_TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME"
RUNS_DIR="$PROJECT_TMP_DIR/runs"
mkdir -p "$RUNS_DIR" "$PROJECT_TMP_DIR/go/mod" "$PROJECT_TMP_DIR/go/build"
chmod 0700 "$PROJECT_TMP_DIR" "$RUNS_DIR"
RUN_DIR="$(mktemp -d "$RUNS_DIR/capacity-XXXXXX")"
chmod 0700 "$RUN_DIR"
mkdir -p "$RUN_DIR/config"
chmod 0700 "$RUN_DIR/config"
cat >"$RUN_DIR/config/server.yml" <<'EOF'
server:
  limits:
    max_active_requests: 64
  rate_limit:
    read:
      requests: 0
      window: 60
    health:
      requests: 0
      window: 60
    global_burst: 0
EOF
chmod 0600 "$RUN_DIR/config/server.yml"
chown 899:899 "$RUN_DIR/config" "$RUN_DIR/config/server.yml"
__random_suffix() { head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
CAPACITY_NETWORK="${PROJECT_NAME}-$(__random_suffix)"
CAPACITY_SERVER_NAME="${PROJECT_NAME}-$(__random_suffix)"
CAPACITY_IMAGE="${CASPEED_CAPACITY_IMAGE:-ghcr.io/casapps/casspeed:latest}"
CAPACITY_CONNECTIONS="${CASPEED_CAPACITY_CONNECTIONS:-500000}"
CAPACITY_RUN_TIMEOUT="${CASPEED_CAPACITY_RUN_TIMEOUT:-3600}"
CAPACITY_REQUEST_INTERVAL="${CASPEED_CAPACITY_REQUEST_INTERVAL:-30s}"
CAPACITY_IDLE_TIMEOUT="${CASPEED_CAPACITY_IDLE_TIMEOUT:-120s}"
CAPACITY_SHARD_SIZE=25000
CAPACITY_SHARDS=0
CAPACITY_NETWORK_CREATED=0
CAPACITY_WORKERS=()

__cleanup() {
  for worker in "${CAPACITY_WORKERS[@]}"; do
    docker stop "$worker" >/dev/null 2>&1 || true
    docker rm -v "$worker" >/dev/null 2>&1 || true
  done
  docker stop "$CAPACITY_SERVER_NAME" >/dev/null 2>&1 || true
  docker rm -v "$CAPACITY_SERVER_NAME" >/dev/null 2>&1 || true
  if [ "$CAPACITY_NETWORK_CREATED" = 1 ]; then
    docker network rm "$CAPACITY_NETWORK" >/dev/null 2>&1 || true
  fi
  if [ -d "$RUN_DIR" ]; then rm -r -- "$RUN_DIR"; fi
}
trap __cleanup EXIT INT TERM

if ! [[ "$CAPACITY_CONNECTIONS" =~ ^[0-9]+$ ]] || [ "$CAPACITY_CONNECTIONS" -lt 500000 ]; then
  echo "ERROR: CASPEED_CAPACITY_CONNECTIONS must be at least 500000" >&2
  exit 64
fi
if ! [[ "$CAPACITY_RUN_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: CASPEED_CAPACITY_RUN_TIMEOUT must be a positive number of seconds" >&2
  exit 64
fi
if ! docker image inspect "$CAPACITY_IMAGE" >/dev/null 2>&1; then
  docker pull "$CAPACITY_IMAGE"
fi
CAPACITY_SHARDS=$(((CAPACITY_CONNECTIONS + CAPACITY_SHARD_SIZE - 1) / CAPACITY_SHARD_SIZE))
if [ "$CAPACITY_SHARDS" -gt 250 ]; then
  echo "ERROR: the isolated network supports at most 250 capacity client shards" >&2
  exit 64
fi

docker network create --driver bridge "$CAPACITY_NETWORK" >/dev/null
CAPACITY_NETWORK_CREATED=1
docker run -d --rm --no-healthcheck --network "$CAPACITY_NETWORK" --cpus=8 --memory=16g --cpu-shares=256 --ulimit nofile=524288:524288 \
  --name "$CAPACITY_SERVER_NAME" --network-alias casspeed-capacity-server \
  -v "$RUN_DIR/config:/config/casspeed" \
  -e LISTEN=0.0.0.0 -e PORT=80 "$CAPACITY_IMAGE" >/dev/null

CAPACITY_SERVER_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CAPACITY_SERVER_NAME")"
if [ -z "$CAPACITY_SERVER_IP" ]; then
  echo "ERROR: unable to determine the server address on the isolated network" >&2
  exit 1
fi
CAPACITY_URL="http://$CAPACITY_SERVER_IP:80/server/healthz"
CAPACITY_READY=0
for _ in $(seq 1 180); do
  if ! docker inspect -f '{{.State.Running}}' "$CAPACITY_SERVER_NAME" 2>/dev/null | grep -qx -- true; then
    echo "ERROR: server container stopped before health became available" >&2
    exit 1
  fi
  if timeout 15 docker run --rm --no-healthcheck --memory=256m --cpus=1 --cpu-shares=256 --network "$CAPACITY_NETWORK" \
    --name "${PROJECT_NAME}-$(__random_suffix)" casjaysdev/go:latest \
    curl -q -fsS --max-time 3 "$CAPACITY_URL" >/dev/null 2>&1; then
    CAPACITY_READY=1
    break
  fi
  sleep 1
done
if [ "$CAPACITY_READY" != 1 ]; then
  echo "ERROR: server health did not become available within 180 seconds" >&2
  exit 1
fi

echo "Preparing $CAPACITY_CONNECTIONS connections across $CAPACITY_SHARDS isolated clients"
for ((shard = 0; shard < CAPACITY_SHARDS; shard++)); do
  shard_connections=$CAPACITY_SHARD_SIZE
  remaining=$((CAPACITY_CONNECTIONS - shard * CAPACITY_SHARD_SIZE))
  if [ "$remaining" -lt "$CAPACITY_SHARD_SIZE" ]; then shard_connections=$remaining; fi
  worker="${PROJECT_NAME}-$(__random_suffix)"
  CAPACITY_WORKERS+=("$worker")
  docker run -d --no-healthcheck --network "$CAPACITY_NETWORK" --cpus=1 --memory=1g --cpu-shares=256 \
    --ulimit nofile=524288:524288 --name "$worker" \
    -v "$PROJECT_ROOT:/app" -v "$PROJECT_TMP_DIR:$PROJECT_TMP_DIR" -w /app \
    -e CGO_ENABLED=0 -e GOMODCACHE="$PROJECT_TMP_DIR/go/mod" \
    -e GOCACHE="$PROJECT_TMP_DIR/go/build" -e CASPEED_CAPACITY_RUN=1 \
    -e CASPEED_CAPACITY_URL="$CAPACITY_URL" \
    -e CASPEED_CAPACITY_CONNECTIONS="$shard_connections" \
    -e CASPEED_CAPACITY_DURATION="$CASPEED_CAPACITY_DURATION" \
    -e CASPEED_CAPACITY_IDLE_TIMEOUT="$CAPACITY_IDLE_TIMEOUT" \
    -e CASPEED_CAPACITY_REQUEST_INTERVAL="$CAPACITY_REQUEST_INTERVAL" \
    -e CASPEED_CAPACITY_BARRIER_DIR="$RUN_DIR" -e CASPEED_CAPACITY_SHARD="$shard" \
    casjaysdev/go:latest go test -tags performance -run '^TestConnectionCapacity$' \
    -count=1 -timeout=55m ./tests/performance >/dev/null
done

DEADLINE=$((SECONDS + CAPACITY_RUN_TIMEOUT))
while :; do
  ready_count=0
  for ((shard = 0; shard < CAPACITY_SHARDS; shard++)); do
    if [ -f "$RUN_DIR/READY.$shard" ]; then
      ready_count=$((ready_count + 1))
    else
      worker="${PROJECT_NAME}-$(__random_suffix)"
      if ! docker inspect -f '{{.State.Running}}' "$worker" 2>/dev/null | grep -qx -- true; then
        docker logs "$worker" >&2
        echo "ERROR: capacity client $shard exited before reaching the start barrier" >&2
        exit 1
      fi
    fi
  done
  if [ "$ready_count" = "$CAPACITY_SHARDS" ]; then break; fi
  if [ "$SECONDS" -ge "$DEADLINE" ]; then
    echo "ERROR: capacity clients did not open all connections before the run timeout" >&2
    exit 1
  fi
  sleep 2
done

touch "$RUN_DIR/START"
echo "All $CAPACITY_CONNECTIONS connections are open; holding for $CASPEED_CAPACITY_DURATION"
while :; do
  running_count=0
  for worker in "${CAPACITY_WORKERS[@]}"; do
    if docker inspect -f '{{.State.Running}}' "$worker" 2>/dev/null | grep -qx -- true; then
      running_count=$((running_count + 1))
    fi
  done
  if [ "$running_count" = 0 ]; then break; fi
  if [ "$SECONDS" -ge "$DEADLINE" ]; then
    echo "ERROR: capacity clients exceeded the $CAPACITY_RUN_TIMEOUT-second limit" >&2
    exit 1
  fi
  sleep 2
done

for worker in "${CAPACITY_WORKERS[@]}"; do
  exit_status="$(docker inspect -f '{{.State.ExitCode}}' "$worker")"
  docker logs "$worker"
  if [ "$exit_status" != 0 ]; then
    echo "ERROR: capacity client $worker exited with status $exit_status" >&2
    exit 1
  fi
done
echo "Capacity acceptance passed: $CAPACITY_CONNECTIONS simultaneous keep-alive connections held for $CASPEED_CAPACITY_DURATION"
