#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202611300743-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Monday, November 30, 2026 05:31 EST
# @@File             :  docker.sh
# @@Description      :  Build and validate CasSpeed binaries in isolated Docker containers
# @@Changelog        :  Diagnose server panics after binary smoke failures
# @@TODO             :  None
# @@Other            :  Temporary and runtime files remain inside disposable containers
# @@Resource         :  Docker, casjaysdev/go:latest, Alpine
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202611300743-git"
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
if [ -z "$PROJECT_ORG" ] || [ -z "$INTERNAL_NAME" ]; then
  echo "ERROR: IDEA.md must define project_org and internal_name" >&2
  exit 1
fi
TMP_ROOT="${TMPDIR:-/tmp}"
PROJECT_TMP_DIR="$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME"
RUN_DIR_ROOT="$PROJECT_TMP_DIR/runs"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
BIN_DIR="${BIN_DIR:-$PROJECT_TMP_DIR/go/bin}"
DOCKER_MEM="${DOCKER_MEM:-4g}"
DOCKER_CPUS="${DOCKER_CPUS:-2}"
DOCKER_CPU_SHARES="${DOCKER_CPU_SHARES:-256}"
DOCKER_TIMEOUT="${DOCKER_TIMEOUT:-3600}"
BUILD_EPOCH="$(date -u +%s)"
COMMIT_ID="$(git rev-parse --short=7 HEAD)"
VERSION="${VERSION:-}"
if [ -z "$VERSION" ] && [ -r release.txt ]; then
  VERSION="$(tr -d '[:space:]' <release.txt)"
fi
if [ -z "$VERSION" ]; then
  VERSION="$COMMIT_ID"
fi
OFFICIAL_SITE="${OFFICIAL_SITE:-}"
if [ -r site.txt ]; then
  OFFICIAL_SITE="$(<site.txt)"
fi
BUILD_LDFLAGS="-X 'main.Version=$VERSION' -X 'main.CommitID=$COMMIT_ID' -X 'main.BuildEpoch=$BUILD_EPOCH' -X 'main.OfficialSite=$OFFICIAL_SITE'"
BUILD_GCFLAGS="all=-N -l"
mkdir -p "$RUN_DIR_ROOT" "$GO_CACHE" "$GO_BUILD" "$BIN_DIR" "$PROJECT_TMP_DIR"
TEST_ROOT="$(mktemp -d "$RUN_DIR_ROOT/$INTERNAL_NAME-XXXXXX")"
__random_suffix() { head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8; }
TEST_NAME="${PROJECT_NAME}-$(__random_suffix)"
BUILD_NAME="${PROJECT_NAME}-$(__random_suffix)"
NETWORK_NAME="${PROJECT_NAME}-$(__random_suffix)"
NETWORK_CREATED=0
ACTIVE_CONTAINER=""

__cleanup() {
  if [ -n "$ACTIVE_CONTAINER" ]; then
    docker rm -v -f "$ACTIVE_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ "$NETWORK_CREATED" -eq 1 ]; then
    if ! docker network rm "$NETWORK_NAME" >/dev/null; then
      echo "ERROR: failed to remove test network $NETWORK_NAME" >&2
    fi
  fi
  rm -r -- "$TEST_ROOT"
}
trap __cleanup EXIT INT TERM

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker not found: binary tests require Docker" >&2
  exit 69
fi

echo "Building server and CLI binaries in the Go toolchain container..."
docker network create --driver bridge "$NETWORK_NAME" >/dev/null
NETWORK_CREATED=1
ACTIVE_CONTAINER="$BUILD_NAME"
timeout -k 30 "$DOCKER_TIMEOUT" docker run --rm --no-healthcheck --name "$BUILD_NAME" --network "$NETWORK_NAME" \
  --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" --cpu-shares="$DOCKER_CPU_SHARES" \
  -v "$PROJECT_ROOT:/app" -v "$PROJECT_TMP_DIR:/project-tmp" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
  -e BUILD_LDFLAGS="$BUILD_LDFLAGS" -e BUILD_GCFLAGS="$BUILD_GCFLAGS" -e PROJECT_NAME="$PROJECT_NAME" \
  casjaysdev/go:latest sh -ec '
    go mod download
    GOOS=$(go env GOOS) GOARCH=$(go env GOARCH) go build -gcflags "$BUILD_GCFLAGS" -ldflags "$BUILD_LDFLAGS" -o "/project-tmp/go/bin/$PROJECT_NAME" ./src
    if [ -d src/client ]; then go build -gcflags "$BUILD_GCFLAGS" -ldflags "$BUILD_LDFLAGS" -o "/project-tmp/go/bin/$PROJECT_NAME-cli" ./src/client; fi
    if [ -d src/agent ]; then go build -gcflags "$BUILD_GCFLAGS" -ldflags "$BUILD_LDFLAGS" -o "/project-tmp/go/bin/$PROJECT_NAME-agent" ./src/agent; fi
  '
ACTIVE_CONTAINER=""

echo "Running binary validation in Alpine..."
ACTIVE_CONTAINER="$TEST_NAME"
timeout -k 30 "$DOCKER_TIMEOUT" docker run --rm --no-healthcheck --name "$TEST_NAME" --network "$NETWORK_NAME" \
  --memory="$DOCKER_MEM" --cpus="$DOCKER_CPUS" --cpu-shares="$DOCKER_CPU_SHARES" \
  -e NO_COLOR=1 -e PROJECT_NAME="$PROJECT_NAME" -e PROJECT_ORG="$PROJECT_ORG" -e INTERNAL_NAME="$INTERNAL_NAME" \
  -v "$BIN_DIR:/app:ro" alpine:latest sh -ec "$(
    cat <<'CONTAINER_SCRIPT'
apk add --no-cache curl bash file jq tor i2pd tzdata ca-certificates util-linux-misc >/dev/null
__curl() { command curl -q --connect-timeout 3 --max-time 120 "$@"; }
__api_curl() { __curl -H 'Accept: application/json' "$@"; }
TMP_ROOT="${TMPDIR:-/tmp}"
PROJECT_TMP_DIR="$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME"
RUN_DIR_ROOT="$PROJECT_TMP_DIR/runs"
mkdir -p "$RUN_DIR_ROOT"
TEST_ROOT="$(mktemp -d "$RUN_DIR_ROOT/$INTERNAL_NAME-XXXXXX")"
chmod 711 "$TEST_ROOT"
__cleanup_test_root() { rm -r -- "$TEST_ROOT"; }
trap __cleanup_test_root EXIT INT TERM
FAILURES=0
__fail() { echo "FAILED: $*" >&2; FAILURES=$((FAILURES + 1)); }
__setup_api_step() {
  local step="$1"
  shift
  if "$@"; then return 0; fi
  echo "FAILED: administrator setup API step $step" >&2
  if [ -f "$TEST_ROOT/setup-$step.json" ]; then cat "$TEST_ROOT/setup-$step.json" >&2; fi
  return 1
}
__check_output() {
  local label="$1"
  shift
  if "$@"; then echo "PASS: $label"; else __fail "$label"; fi
}

echo "Checking binary metadata and command help..."
__check_output "server version" /app/casspeed --version
__check_output "server help" /app/casspeed --help
__check_output "CLI version" /app/casspeed-cli --version
__check_output "CLI help" /app/casspeed-cli --help
if cp /app/casspeed "$TEST_ROOT/casspeed-renamed" && chmod +x "$TEST_ROOT/casspeed-renamed"; then
  "$TEST_ROOT/casspeed-renamed" --help > "$TEST_ROOT/renamed-help.txt" 2>&1
  if grep -- "casspeed-renamed" "$TEST_ROOT/renamed-help.txt" >/dev/null; then echo "PASS: renamed binary help"; else __fail "renamed binary help"; fi
else __fail "copy renamed server binary"; fi
if file /app/casspeed > "$TEST_ROOT/server-file.txt"; then echo "PASS: server binary file information"; else __fail "server binary file information"; fi

__cleanup_server() {
  if [ -n "${SERVER_PID:-}" ]; then kill "$SERVER_PID" >/dev/null 2>&1 || true; wait "$SERVER_PID" 2>/dev/null || true; fi
  rm -r -- "$TEST_ROOT"
}
trap __cleanup_server EXIT INT TERM

echo "Starting server with isolated runtime directories..."
mkdir -p "$TEST_ROOT/config"
mkdir -p "$TEST_ROOT/cache" "$TEST_ROOT/backup" "$TEST_ROOT/run"
cat > "$TEST_ROOT/config/server.yml" <<'SERVER_CONFIG'
server:
  rate_limit:
    read: { requests: 1000, window: 60 }
    write: { requests: 1000, window: 60 }
    health: { requests: 1000, window: 60 }
    strict: { requests: 1000, window: 60 }
    auth_failures: { requests: 1000, window: 60 }
    global_burst: 1000
  users:
    registration:
      require_email_verification: false
test:
  max_concurrent: 10
  min_interval: 0
SERVER_CONFIG
chmod 600 "$TEST_ROOT/config/server.yml"
/app/casspeed \
  --address 127.0.0.1 --port 64580 \
  --config "$TEST_ROOT/config" --data "$TEST_ROOT/data" \
  --cache "$TEST_ROOT/cache" --log "$TEST_ROOT/log" \
  --backup "$TEST_ROOT/backup" --pid "$TEST_ROOT/run/casspeed.pid" \
  --mode development >"$TEST_ROOT/server.log" 2>&1 &
SERVER_PID=$!
READY=0
for attempt in $(seq 1 40); do
  if __curl --connect-timeout 2 --max-time 5 -fsS http://127.0.0.1:64580/api/v1/server/healthz >/dev/null 2>&1; then READY=1; break; fi
  sleep 0.25
done
if [ "$READY" -ne 1 ]; then cat "$TEST_ROOT/server.log" >&2; __fail "server startup"; fi
if ! id "$INTERNAL_NAME" >/dev/null 2>&1; then __fail "service account provisioning"; fi
SERVICE_UID="$(id -u "$INTERNAL_NAME")"
SERVER_UID="$(awk '/^Uid:/ {print $2}' "/proc/$SERVER_PID/status")"
if [ "$SERVER_UID" != "$SERVICE_UID" ]; then __fail "server privilege drop (uid $SERVER_UID, expected $SERVICE_UID)"; fi
echo "PASS: server runs as dedicated service account $INTERNAL_NAME"

__request_ok() {
  local label="$1"
  shift
  if __curl -fsS "$@" >/dev/null; then echo "PASS: $label"; else __fail "$label"; fi
}

echo "Checking API representations and public pages..."
__request_ok "health API JSON" -H 'Accept: application/json' http://127.0.0.1:64580/api/v1/server/healthz
__request_ok "health API text suffix" http://127.0.0.1:64580/api/v1/server/healthz.txt
__request_ok "health API text Accept" -H "Accept: text/plain" http://127.0.0.1:64580/api/v1/server/healthz
__request_ok "health API JSON Accept" -H "Accept: application/json" http://127.0.0.1:64580/api/v1/server/healthz
if __api_curl -fsS http://127.0.0.1:64580/api/v1/server/healthz -o "$TEST_ROOT/health.json" &&
  jq -e '.features.tor | has("enabled") and has("running") and has("status")' "$TEST_ROOT/health.json" >/dev/null &&
  jq -e '.features.i2p | has("enabled") and has("running") and has("status")' "$TEST_ROOT/health.json" >/dev/null; then
  echo "PASS: health API includes Tor and I2P state"
else
  __fail "health API Tor and I2P state"
fi
__request_ok "health alias" http://127.0.0.1:64580/api/healthz
__request_ok "OpenAPI document" http://127.0.0.1:64580/api/v1/server/swagger
for page in about privacy contact help help/mcp terms dpo security security/policy security/thanks docs/graphql docs/swagger; do
  label="public page /server/$page"
  if __curl --retry 1 --retry-delay 1 --retry-all-errors -fsS "http://127.0.0.1:64580/server/$page" >/dev/null; then
    echo "PASS: $label"
  else
    __fail "$label"
    echo "Recent server log (credentials redacted):" >&2
    tail -n 80 "$TEST_ROOT/server.log" | sed -E 's/(Setup Token: ).*/\1[redacted]/; s/(adm_|usr_)[A-Za-z0-9_-]+/[token-redacted]/g' >&2
  fi
done
for asset in \
  vendor/graphiql/graphiql.min.js \
  vendor/graphiql/graphiql.min.css \
  vendor/graphiql/react.production.min.js \
  vendor/graphiql/react-dom.production.min.js \
  js/docs-graphql.js; do
  __request_ok "local GraphiQL asset $asset" "http://127.0.0.1:64580/static/$asset"
done

echo "Checking CasSpeed speed-test and share endpoints..."
if __api_curl -fsS -c "$TEST_ROOT/owner-cookies.txt" -b "$TEST_ROOT/owner-cookies.txt" -X POST \
  http://127.0.0.1:64580/api/v1/speed-tests -o "$TEST_ROOT/speed-test-start.json"; then
  TEST_ID="$(jq -er '.data.test_id' "$TEST_ROOT/speed-test-start.json")" || TEST_ID=""
  if [ -n "$TEST_ID" ] && __api_curl -fsS -b "$TEST_ROOT/owner-cookies.txt" \
    "http://127.0.0.1:64580/api/v1/speed-tests/$TEST_ID/download?bytes=65536" -o "$TEST_ROOT/download.bin" &&
    [ "$(wc -c < "$TEST_ROOT/download.bin")" -eq 65536 ]; then
    echo "PASS: owner-scoped speed-test download"
  else
    __fail "owner-scoped speed-test download"
  fi
  head -c 65536 /dev/zero > "$TEST_ROOT/upload.bin"
  if __api_curl -fsS -b "$TEST_ROOT/owner-cookies.txt" -H 'Content-Type: application/octet-stream' \
    --data-binary "@$TEST_ROOT/upload.bin" "http://127.0.0.1:64580/api/v1/speed-tests/$TEST_ID/uploads" \
    -o "$TEST_ROOT/upload-response.json" && jq -e '.data.bytes == 65536' "$TEST_ROOT/upload-response.json" >/dev/null; then
    echo "PASS: owner-scoped speed-test upload"
  else
    __fail "owner-scoped speed-test upload"
  fi
  if __api_curl -fsS -b "$TEST_ROOT/owner-cookies.txt" "http://127.0.0.1:64580/api/v1/speed-tests/$TEST_ID" -o "$TEST_ROOT/result.json" &&
    __api_curl -fsS -b "$TEST_ROOT/owner-cookies.txt" -H 'Content-Type: application/json' -d '{"include_username":false}' \
    "http://127.0.0.1:64580/api/v1/speed-tests/$TEST_ID/shares" -o "$TEST_ROOT/share.json"; then
    SHARE_CODE="$(jq -er '.data.code' "$TEST_ROOT/share.json")" || SHARE_CODE=""
    if [ -n "$SHARE_CODE" ] && __curl -fsS "http://127.0.0.1:64580/api/v1/shares/$SHARE_CODE" -o "$TEST_ROOT/shared-result.json" &&
      __curl -fsS "http://127.0.0.1:64580/api/v1/shares/$SHARE_CODE/images/png" -o "$TEST_ROOT/share.png" &&
      __curl -fsS "http://127.0.0.1:64580/api/v1/shares/$SHARE_CODE/images/svg" -o "$TEST_ROOT/share.svg" &&
      file "$TEST_ROOT/share.png" | grep -qi -- 'PNG image' && grep -q -- '<svg' "$TEST_ROOT/share.svg"; then
      echo "PASS: shared result and PNG/SVG exports"
    else
      __fail "shared result and PNG/SVG exports"
    fi
  else
    __fail "owner-scoped result and share creation"
  fi
else
  __fail "start speed test"
fi

GRAPHQL_RESPONSE="$(
  __api_curl -fsS 'http://127.0.0.1:64580/api/v1/server/graphql?query=%7Bhealth%7Bstatus%7D%7D'
)" || __fail "GraphQL health query"
HEALTH_STATUS="$(jq -r '.status' "$TEST_ROOT/health.json")"
if printf "%s" "$GRAPHQL_RESPONSE" | jq -e --arg status "$HEALTH_STATUS" '.data.health.status == $status' >/dev/null; then
  echo "PASS: GraphQL health query matches REST health"
else
  __fail "GraphQL health query response"
fi

MCP_STATUS="$(
  __curl -sS -o "$TEST_ROOT/mcp-response.json" -w "%{http_code}" -X POST \
    http://127.0.0.1:64580/mcp -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
)" || __fail "MCP unauthenticated request"
if [ "$MCP_STATUS" = "401" ] && jq -e '.ok == false and .error == "UNAUTHORIZED"' "$TEST_ROOT/mcp-response.json" >/dev/null; then
  echo "PASS: MCP requires bearer token"
else
  __fail "MCP bearer authentication"
fi

HOME_PAGE="$(__curl -fsS -H "Accept: text/html" http://127.0.0.1:64580/)" || __fail "home page"
if printf "%s" "$HOME_PAGE" | grep -- "/server/administration" >/dev/null; then __fail "public home page hides admin path"; else echo "PASS: public home page hides admin path"; fi

echo "Completing administrator setup through the setup API..."
SETUP_TOKEN="$(script -qefc "/app/${PROJECT_NAME} --config $TEST_ROOT/config --maintenance setup-token" /dev/null | sed -n 's/^Setup token (shown once): //p' | tr -d '\r')"
if [ -z "$SETUP_TOKEN" ]; then
  __fail "setup token could not be rotated through the root-only TTY command"
else
  API_BASE="http://127.0.0.1:64580/api/v1/server/administration/setup"
  if __setup_api_step verify __api_curl -fsS -c "$TEST_ROOT/cookies.txt" -b "$TEST_ROOT/cookies.txt" -X POST \
    -H "Authorization: Bearer $SETUP_TOKEN" \
    "$API_BASE/verify" -o "$TEST_ROOT/setup-verify.json" &&
    __setup_api_step account __api_curl -fsS -b "$TEST_ROOT/cookies.txt" \
    -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' \
    -d '{"admin_username":"testoperator","admin_email":"operator@example.test","admin_password":"Strong-Test-Password-782!"}' \
    "$API_BASE/account" -o "$TEST_ROOT/setup-account.json" &&
    __setup_api_step token __api_curl -fsS -b "$TEST_ROOT/cookies.txt" -H "Authorization: Bearer $SETUP_TOKEN" -X POST "$API_BASE/token" -o "$TEST_ROOT/setup-token.json" &&
    __setup_api_step config __api_curl -fsS -b "$TEST_ROOT/cookies.txt" -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' \
    -d '{"app_name":"CasSpeed Test","domain":"localhost","mode":"development","timezone":"UTC"}' "$API_BASE/config" -o "$TEST_ROOT/setup-config.json" &&
    __setup_api_step security __api_curl -fsS -b "$TEST_ROOT/cookies.txt" -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' \
    -d '{"enable_2fa":false,"backup_encryption_password":""}' "$API_BASE/security" -o "$TEST_ROOT/setup-security.json" &&
    __setup_api_step services __api_curl -fsS -b "$TEST_ROOT/cookies.txt" -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' \
    -d '{"enable_ssl":false,"enable_users":true}' "$API_BASE/services" -o "$TEST_ROOT/setup-services.json" &&
    __setup_api_step complete __api_curl -fsS -b "$TEST_ROOT/cookies.txt" \
    -H "Authorization: Bearer $SETUP_TOKEN" -X POST \
    "$API_BASE/complete" -o "$TEST_ROOT/setup-complete.json"; then
    ADMIN_TOKEN="$(jq -er '.api_token' "$TEST_ROOT/setup-token.json")" || ADMIN_TOKEN=""
    if [ -n "$ADMIN_TOKEN" ] && jq -e '.success == true' "$TEST_ROOT/setup-complete.json" >/dev/null; then
      echo "PASS: administrator setup and one-time API token issuance"
    else
      __fail "administrator setup completion response"
    fi
  else
    __fail "administrator setup API sequence"
    echo "Recent server log (credentials redacted):" >&2
    tail -n 80 "$TEST_ROOT/server.log" | sed -E 's/(Setup Token: ).*/\1[redacted]/; s/(adm_|usr_)[A-Za-z0-9_-]+/[token-redacted]/g' >&2
  fi
fi

echo "Creating a regular-user API token..."
if __api_curl -fsS -H 'Content-Type: application/json' \
  -d '{"username":"smokeuser","email":"smokeuser@example.test","password":"Strong-User-Password-782!"}' \
  http://127.0.0.1:64580/api/v1/server/auth/register -o "$TEST_ROOT/user-register.json" &&
  __api_curl -fsS -H 'Content-Type: application/json' \
    -d '{"identifier":"smokeuser","password":"Strong-User-Password-782!"}' \
    http://127.0.0.1:64580/api/v1/server/auth/login -o "$TEST_ROOT/user-login.json"; then
  USER_TOKEN="$(jq -er '.data.token' "$TEST_ROOT/user-login.json")" || USER_TOKEN=""
  if [ -n "$USER_TOKEN" ] && __api_curl -fsS -H "Authorization: Bearer $USER_TOKEN" \
    http://127.0.0.1:64580/api/v1/server/auth/check -o "$TEST_ROOT/user-auth-check.json" &&
    jq -e '.kind == "user"' "$TEST_ROOT/user-auth-check.json" >/dev/null; then
    echo "PASS: registered user receives a linked API token"
  else
    __fail "registered user login token authentication"
    if [ -f "$TEST_ROOT/user-auth-check.json" ]; then cat "$TEST_ROOT/user-auth-check.json" >&2; fi
  fi
  if [ -n "$USER_TOKEN" ] && __api_curl -fsS -H "Authorization: Bearer $USER_TOKEN" -X POST \
    http://127.0.0.1:64580/api/v1/speed-tests -o "$TEST_ROOT/user-speed-test.json"; then
    USER_TEST_ID="$(jq -er '.data.test_id' "$TEST_ROOT/user-speed-test.json")" || USER_TEST_ID=""
    if [ -n "$USER_TEST_ID" ]; then echo "PASS: linked user starts an owned speed test"; else __fail "linked user speed-test identifier"; fi
  else
    __fail "linked user starts an owned speed test"
  fi
  if [ -n "$USER_TOKEN" ]; then
    USER_HISTORY_STATUS="$(__api_curl -sS -o "$TEST_ROOT/user-history.json" -w '%{http_code}' -H "Authorization: Bearer $USER_TOKEN" http://127.0.0.1:64580/api/v1/speed-tests)" || USER_HISTORY_STATUS=000
    if [ "$USER_HISTORY_STATUS" = "200" ] && jq -e '.ok == true' "$TEST_ROOT/user-history.json" >/dev/null; then
      echo "PASS: user bearer token reads history over HTTP"
    else
      __fail "user bearer token reads history over HTTP (status $USER_HISTORY_STATUS)"
      if [ -f "$TEST_ROOT/user-history.json" ]; then cat "$TEST_ROOT/user-history.json" >&2; fi
    fi
  fi
else
  __fail "regular-user registration and API login"
fi

if [ -n "${ADMIN_TOKEN:-}" ]; then
  if __api_curl -fsS -H "Authorization: Bearer $ADMIN_TOKEN" \
    http://127.0.0.1:64580/api/v1/server/administration/status -o "$TEST_ROOT/admin-status.json"; then
    echo "PASS: setup-issued administrator token authenticates"
  else
    __fail "setup-issued administrator token authentication"
  fi
fi

OPERATOR_TOKEN="$(awk '
  /^server:$/ { in_server=1; next }
  in_server && /^    token:/ {
    sub(/^[[:space:]]*token:[[:space:]]*/, "")
    gsub(/["\047]/, "")
    print
    exit
  }
' "$TEST_ROOT/config/secrets.yml" 2>/dev/null || true)"
echo "Operator token fixture shape: ${#OPERATOR_TOKEN} characters, ${OPERATOR_TOKEN%%_*} prefix"
OPERATOR_ROUTE="http://127.0.0.1:64580/api/v1/server/administration/security/settings"
if [ -x /app/casspeed-cli ]; then
  CLI_HEALTH="$(/app/casspeed-cli --server http://127.0.0.1:64580 --format json health 2>"$TEST_ROOT/cli-health.err")" &&
    printf '%s' "$CLI_HEALTH" | grep -Eqi -- '"status"[[:space:]]*:[[:space:]]*"(healthy|degraded)"' &&
    echo "PASS: CLI health command" || __fail "CLI health command returns healthy or degraded JSON"
  if [ -n "${USER_TOKEN:-}" ]; then
    if /app/casspeed-cli --server http://127.0.0.1:64580 --token "$USER_TOKEN" --format json history >"$TEST_ROOT/cli-history.json" 2>"$TEST_ROOT/cli-history.err" &&
      jq -e '.ok == true' "$TEST_ROOT/cli-history.json" >/dev/null; then
      echo "PASS: CLI authenticated history read"
    else
      __fail "CLI authenticated history read"
      sed "s/$USER_TOKEN/[redacted]/g" "$TEST_ROOT/cli-history.err" >&2
    fi
  fi
  if [ -n "${USER_TOKEN:-}" ] && [ -n "${USER_TEST_ID:-}" ]; then
    if /app/casspeed-cli --server http://127.0.0.1:64580 --token "$USER_TOKEN" --format json share "$USER_TEST_ID" >"$TEST_ROOT/cli-share.json" 2>"$TEST_ROOT/cli-share.err" &&
      jq -e '.ok == true' "$TEST_ROOT/cli-share.json" >/dev/null; then
      echo "PASS: CLI authenticated share write"
    else
      __fail "CLI authenticated share write"
      sed "s/$USER_TOKEN/[redacted]/g" "$TEST_ROOT/cli-share.err" >&2
    fi
  fi
  if [ -n "${USER_TOKEN:-}" ]; then
    if /app/casspeed-cli --server http://127.0.0.1:64580 --token "$USER_TOKEN" test >"$TEST_ROOT/cli-test.out" 2>"$TEST_ROOT/cli-test.err" &&
      grep -q -- '^Test ' "$TEST_ROOT/cli-test.out"; then
      echo "PASS: CLI speed-test command with authenticated API token"
    else
      __fail "CLI authenticated speed-test command"
      sed "s/$USER_TOKEN/[redacted]/g" "$TEST_ROOT/cli-test.err" >&2
      echo "Recent server log (credentials redacted):" >&2
      tail -n 80 "$TEST_ROOT/server.log" | sed -E 's/(Setup Token: ).*/\1[redacted]/; s/(adm_|usr_)[A-Za-z0-9_-]+/[token-redacted]/g' >&2
    fi
  fi
  if /app/casspeed-cli --server http://127.0.0.1:64580 --token adm_00000000000000000000000000000000 history >"$TEST_ROOT/cli-bad-token.out" 2>"$TEST_ROOT/cli-bad-token.err"; then
    __fail "CLI rejects invalid token"
  elif grep -Eqi -- 'unauthorized|forbidden|invalid|authentication' "$TEST_ROOT/cli-bad-token.err" "$TEST_ROOT/cli-bad-token.out"; then
    echo "PASS: CLI invalid-token failure"
  else
    __fail "CLI invalid-token error message"
  fi
fi
for auth_case in missing wrong linked real query; do
  case "$auth_case" in
    missing) status="$(__api_curl -sS -o /dev/null -w '%{http_code}' "$OPERATOR_ROUTE")" || status=000; expected=401 ;;
    wrong) status="$(__api_curl -sS -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer adm_invalid' "$OPERATOR_ROUTE")" || status=000; expected=401 ;;
    linked) status="$(__api_curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $USER_TOKEN" "$OPERATOR_ROUTE")" || status=000; expected=403 ;;
    real) status="$(__api_curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $OPERATOR_TOKEN" "$OPERATOR_ROUTE")" || status=000; expected=200 ;;
    query) status="$(__api_curl -sS -o /dev/null -w '%{http_code}' "$OPERATOR_ROUTE?token=$OPERATOR_TOKEN")" || status=000; expected=401 ;;
  esac
  if [ "$status" = "$expected" ]; then
    echo "PASS: operator-token $auth_case route status $status"
  else
    __fail "operator-token $auth_case route status $status (expected $expected)"
  fi
done
if [ -n "${ADMIN_TOKEN:-}" ]; then
  status="$(__api_curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ADMIN_TOKEN" "$OPERATOR_ROUTE")" || status=000
  if [ "$status" = 200 ]; then echo "PASS: setup-issued admin token authenticates on operator settings"; else __fail "setup-issued admin token operator route status $status"; fi
fi

if [ "$FAILURES" -gt 0 ]; then
  echo "ERROR: $FAILURES binary checks failed" >&2
  exit 1
fi
echo "All binary checks passed"
CONTAINER_SCRIPT
  )" || exit $?

# ex: ts=2 sw=2 et filetype=sh
