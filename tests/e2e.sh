#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  YYYYMMDDHHMM-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Monday, December 01, 2026 02:25 EST
# @@File             :  e2e.sh
# @@Description      :  Run the on-demand browser E2E suite in isolated Docker containers
# @@Changelog        :  Add hermetic Chromium and application E2E runner
# @@TODO             :  None
# @@Other            :  E2E is never part of the commit gate
# @@Resource         :  Docker, casjaysdev/go:latest, chromedp/headless-shell
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="YYYYMMDDHHMM-git"
RUN_USER="${USER:-$(id -un)}"
SET_UID="${UID}"
SCRIPT_SRC_DIR="$(cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)"
export APPNAME VERSION RUN_USER SET_UID
set -eo pipefail

SCRIPT_DIR="$SCRIPT_SRC_DIR"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
cd -- "$PROJECT_ROOT"

PROJECT_NAME="$(awk -F: '$1 == "project_name" {gsub(/[[:space:]]/, "", $2); print $2}' IDEA.md)"
PROJECT_ORG="$(awk -F: '$1 == "project_org" {gsub(/[[:space:]]/, "", $2); print $2}' IDEA.md)"
INTERNAL_NAME="$(awk -F: '$1 == "internal_name" {gsub(/[[:space:]]/, "", $2); print $2}' IDEA.md)"
if [[ -z "$PROJECT_NAME" || -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" ]]; then
  echo "ERROR: IDEA.md must define project_name, project_org, and internal_name" >&2
  exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker is required for browser E2E testing" >&2
  exit 69
fi

# - - - - - - - - - - - - - - - - - - - - - - - - -

TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME"
RUNS_DIR="$PROJECT_TMP_DIR/runs"
GO_CACHE="${CASSPEED_E2E_GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${CASSPEED_E2E_GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
mkdir -p "$RUNS_DIR" "$GO_CACHE" "$GO_BUILD"
chmod 700 "$PROJECT_TMP_DIR" "$RUNS_DIR"
RUN_DIR="$(mktemp -d "$RUNS_DIR/$INTERNAL_NAME-XXXXXX")"
chmod 700 "$RUN_DIR"
RUN_ID="$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
CHROME_NAME="$PROJECT_NAME-browser-$RUN_ID"
RUNNER_NAME="$PROJECT_NAME-$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
NETWORK_NAME="$PROJECT_NAME-$RUN_ID"
NETWORK_CREATED=0
CHROME_STARTED=0
RUNNER_STARTED=0
KEEP_ARTIFACTS="${CASSPEED_E2E_KEEP_ARTIFACTS:-0}"

__cleanup() {
  local result=$?
  if [[ "$RUNNER_STARTED" -eq 1 ]] && docker container inspect "$RUNNER_NAME" >/dev/null 2>&1; then
    if ! docker rm -v -f "$RUNNER_NAME" >/dev/null; then
      echo "ERROR: failed to remove E2E runner $RUNNER_NAME" >&2
      result=1
    fi
  fi
  if [[ "$CHROME_STARTED" -eq 1 ]]; then
    docker logs "$CHROME_NAME" >"$RUN_DIR/chromium.log" 2>&1 || true
    docker rm -v -f "$CHROME_NAME" >/dev/null 2>&1 || true
  fi
  if [[ "$NETWORK_CREATED" -eq 1 ]]; then
    if ! docker network rm "$NETWORK_NAME" >/dev/null; then
      echo "ERROR: failed to remove E2E network $NETWORK_NAME" >&2
      result=1
    fi
  fi
  if [[ "$result" -eq 0 || "$KEEP_ARTIFACTS" -eq 0 ]]; then
    rm -r -- "$RUN_DIR"
  else
    echo "E2E artifacts retained in $RUN_DIR" >&2
  fi
  exit "$result"
}
trap __cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker network create --driver bridge --internal "$NETWORK_NAME" >/dev/null
NETWORK_CREATED=1
docker run -d --rm --no-healthcheck --name "$CHROME_NAME" --network "$NETWORK_NAME" \
  --memory="${CASSPEED_E2E_CHROME_MEM:-2g}" --cpus="${CASSPEED_E2E_CHROME_CPUS:-2}" --cpu-shares="${CASSPEED_E2E_DOCKER_CPU_SHARES:-256}" \
  -v "$RUN_DIR/artifacts:/e2e-run/artifacts:ro" \
  --network-alias casspeed-e2e-chrome --shm-size=1g \
  "${CASSPEED_E2E_CHROMEDP_IMAGE:-chromedp/headless-shell:latest}" \
  --ignore-certificate-errors >/dev/null
CHROME_STARTED=1
CHROME_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CHROME_NAME")"
if [[ -z "$CHROME_IP" ]]; then
  echo "ERROR: unable to determine Chromium container address" >&2
  exit 1
fi

mkdir -p "$RUN_DIR/artifacts"
chmod 700 "$RUN_DIR/artifacts"
RUNNER_STARTED=1
if ! timeout -k 30 "${CASSPEED_E2E_TIMEOUT:-6900}" docker run --rm --no-healthcheck --name "$RUNNER_NAME" \
  --network "$NETWORK_NAME" --memory="${CASSPEED_E2E_DOCKER_MEM:-4g}" --cpus="${CASSPEED_E2E_DOCKER_CPUS:-2}" \
  --network-alias casspeed-e2e-runner --cpu-shares="${CASSPEED_E2E_DOCKER_CPU_SHARES:-256}" \
  -v "$PROJECT_ROOT:/app:ro" -v "$RUN_DIR:/e2e-run" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
  -e CASSPEED_E2E_CHROME="http://$CHROME_IP:9222" \
  -e CASSPEED_E2E_ARTIFACT_DIR=/e2e-run/artifacts \
  -e CASSPEED_E2E_TEST_REGEX="${CASSPEED_E2E_TEST_REGEX:-}" \
  -e CASSPEED_E2E_PAGE_SHARD="${CASSPEED_E2E_PAGE_SHARD:-}" \
  -e CASSPEED_E2E_PAGE_FILTER="${CASSPEED_E2E_PAGE_FILTER:-}" \
  -e CASSPEED_E2E_TEST_TIMEOUT="${CASSPEED_E2E_TEST_TIMEOUT:-100m}" \
  casjaysdev/go:latest bash -ec '
    mkdir -p /e2e-run/config /e2e-run/data /e2e-run/cache /e2e-run/log /e2e-run/backup /e2e-run/bin
    chmod 711 /e2e-run
    chmod 700 /e2e-run/config /e2e-run/data
    port="$(shuf -i 64000-64999 -n 1)"
    setup_token="$(od -An -N16 -tx1 /dev/urandom | tr -d " \n")"
    operator_token="adm_$(od -An -N16 -tx1 /dev/urandom | tr -d " \n")"
    printf "%s" "$setup_token" | sha256sum | cut -d " " -f1 > /e2e-run/config/setup_token.txt
    chmod 600 /e2e-run/config/setup_token.txt
    cat > /e2e-run/config/secrets.yml <<EOF
server:
  token: $operator_token
EOF
    chmod 600 /e2e-run/config/secrets.yml
    cat > /e2e-run/config/server.yml <<EOF
lang: en
server:
  mode: production
  i2p:
    enabled: false
  users:
    enabled: true
    registration:
      mode: open
      require_email_verification: false
  scheduler:
    tasks:
      geoip_update: {enabled: false}
      cve_update: {enabled: false}
      blocklist_update: {enabled: false}
test:
  default_duration: 1
  max_concurrent: 3
  min_interval: 0
EOF
    chmod 600 /e2e-run/config/server.yml
    mkdir -p /e2e-run/config/server.d
    cat > /e2e-run/config/server.d/security.yml <<EOF
server:
  security:
    ip_block:
      enabled: false
  rate_limit:
    read: {requests: 1000000, window: 60}
    write: {requests: 1000000, window: 60}
    global_burst: 1000000
    auth:
      login: {requests: 1000000, window: 60}
      password_reset: {requests: 1000000, window: 60}
      registration: {requests: 1000000, window: 60}
EOF
    chmod 600 /e2e-run/config/server.d/security.yml
    go build -o /e2e-run/bin/casspeed ./src
    /e2e-run/bin/casspeed --config /e2e-run/config --data /e2e-run/data \
      --cache /e2e-run/cache --log /e2e-run/log --backup /e2e-run/backup \
      --address 0.0.0.0 --port "$port" --debug \
      > /e2e-run/server.log 2>&1 &
    server_pid=$!
    __cleanup_server() {
      kill "$server_pid" >/dev/null 2>&1 || true
      wait "$server_pid" 2>/dev/null || true
    }
    trap __cleanup_server EXIT INT TERM
    ready=0
    for attempt in $(seq 1 80); do
      if curl -q -fsS --connect-timeout 1 --max-time 2 \
        "http://127.0.0.1:$port/api/v1/server/healthz" >/dev/null 2>&1; then ready=1; break; fi
      sleep 0.25
    done
    if [ "$ready" -ne 1 ]; then
      cat /e2e-run/server.log >&2
      exit 1
    fi
    export CASSPEED_E2E_URL="http://127.0.0.1:$port"
    runner_ip="$(hostname -i)"
    runner_ip="${runner_ip%% *}"
    if [ -z "$runner_ip" ]; then
      echo "ERROR: unable to determine E2E runner container address" >&2
      exit 1
    fi
    export CASSPEED_E2E_BROWSER_URL="http://$runner_ip:$port"
    export CASSPEED_E2E_SETUP_TOKEN="$setup_token"
    export CASSPEED_E2E_OPERATOR_TOKEN="$operator_token"
    test_args=(-count=1 -tags=e2e "-timeout=${CASSPEED_E2E_TEST_TIMEOUT:-100m}")
    printf "%s  %s\n" "29348999450cdf2849a8e70b7912fc2da85a849da39c0d0d5394f51d4a9ed95c" "tests/e2e/vendor/axe.min.js" | sha256sum -c - >/dev/null
    if [ -n "$CASSPEED_E2E_TEST_REGEX" ]; then
      test_args+=(-run "$CASSPEED_E2E_TEST_REGEX")
    fi
    if go test "${test_args[@]}" ./tests/e2e/... > /e2e-run/e2e.log 2>&1; then
      cat /e2e-run/e2e.log
    else
      result=$?
      cat /e2e-run/e2e.log
      exit "$result"
    fi
  '; then
  KEEP_ARTIFACTS=1
  echo "Browser E2E suite failed. Failure artifacts and server log: $RUN_DIR"
  exit 1
fi

# - - - - - - - - - - - - - - - - - - - - - - - - -
# ex: ts=2 sw=2 et filetype=sh
