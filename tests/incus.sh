#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202611300444-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Monday, November 30, 2026 04:44 EST
# @@File             :  incus.sh
# @@Description      :  Run the full application suite under systemd and OpenRC
# @@Changelog        :  Align the Incus tier with the current binary test contract
# @@TODO             :  None
# @@Other            :  Test resources are scoped and removed by exact name
# @@Resource         :  Incus, Docker, casjaysdev/go:latest
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202611300444-git"
CASPEED_VERSION="202611300444-git"
RUN_USER="${USER:-$(id -un)}"
SET_UID="${UID}"
SCRIPT_SRC_DIR="$(cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)"
export APPNAME VERSION CASPEED_VERSION RUN_USER SET_UID
set -eo pipefail

# Check if incus is available
if ! command -v incus &>/dev/null; then
  echo "ERROR: incus not found. Install incus or use tests/docker.sh" >&2
  exit 69
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker is required to build test binaries with casjaysdev/go:latest" >&2
  exit 69
fi

SCRIPT_DIR="$SCRIPT_SRC_DIR"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
cd -- "$PROJECT_ROOT"

# Usage: tests/incus.sh [systemd|openrc|all]   (default: all)
# systemd runs in a Debian container, openrc in an Alpine container; each gets the full test run
MODE="${1:-all}"
case "$MODE" in
  systemd | openrc) MODES="$MODE" ;;
  all) MODES="systemd openrc" ;;
  *)
    echo "Usage: $0 [systemd|openrc|all]" >&2
    exit 2
    ;;
esac

# Detect project info from IDEA.md
PROJECT_NAME="$(awk -F: '$1 == "project_name" {gsub(/[[:space:]]/, "", $2); print $2}' IDEA.md)"
PROJECT_ORG="$(awk -F: '$1 == "project_org" {gsub(/[[:space:]]/, "", $2); print $2}' IDEA.md)"
INTERNAL_NAME="$(awk -F: '$1 == "internal_name" {gsub(/[[:space:]]/, "", $2); print $2}' IDEA.md)"
INTERNAL_ORG="$(awk -F: '$1 == "internal_org" {gsub(/[[:space:]]/, "", $2); print $2}' IDEA.md)"
API_VERSION="$(awk -F: '$1 == "api_version" {gsub(/[[:space:]]/, "", $2); print $2}' IDEA.md)"
if [ -z "$PROJECT_NAME" ] || [ -z "$PROJECT_ORG" ] || [ -z "$INTERNAL_NAME" ] || [ -z "$INTERNAL_ORG" ] || [ -z "$API_VERSION" ]; then
  echo "ERROR: IDEA.md must define project_name, project_org, internal_name, internal_org, and api_version" >&2
  exit 1
fi
TMP_ROOT="${TMPDIR:-/tmp}"
PROJECT_TMP_DIR="$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME"
CONTAINER_PREFIX="${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
CONTAINERS=()

# Incus images, one per init system: systemd uses the latest Debian stable, OpenRC uses the
# latest stable Alpine release (update both when new stable releases ship)
INCUS_IMAGE_SYSTEMD="images:debian/trixie"
INCUS_IMAGE_OPENRC="images:alpine/3.24"

# Resource caps for every instance (the counterparts of DOCKER_CPUS and DOCKER_MEM); override from the environment
CASPEED_INCUS_CPUS="${CASPEED_INCUS_CPUS:-2}"
CASPEED_INCUS_MEM="${CASPEED_INCUS_MEM:-4GiB}"

# CPU priority for a container (0 lowest, 10 highest, the Incus default); only matters while CPU is contended
CASPEED_INCUS_CPU_PRIORITY="${CASPEED_INCUS_CPU_PRIORITY:-2}"

# Ceilings in seconds: one quick exec step, a package install, and the whole remote test run; override from the environment
CASPEED_INCUS_OP_TIMEOUT="${CASPEED_INCUS_OP_TIMEOUT:-60}"
CASPEED_INCUS_INSTALL_TIMEOUT="${CASPEED_INCUS_INSTALL_TIMEOUT:-900}"
CASPEED_INCUS_RUN_TIMEOUT="${CASPEED_INCUS_RUN_TIMEOUT:-3600}"

__cleanup() {
  local c
  for c in "${CONTAINERS[@]}"; do incus delete "$c" --force 2>/dev/null || true; done
}
trap __cleanup EXIT INT TERM

# The binary output directory follows the Makefile BIN_DIR (default $PROJECT_TMP_DIR/go/bin).
BIN_DIR="${BINDIR:-$PROJECT_TMP_DIR/go/bin}"

# `make build` creates debug binaries for the host platform and all supported targets.
CASPEED_GO_CACHE="${CASPEED_GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
CASPEED_GO_BUILD="${CASPEED_GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
mkdir -p "$CASPEED_GO_CACHE" "$CASPEED_GO_BUILD" "$BIN_DIR" "$PROJECT_TMP_DIR"

CASPEED_VERSION="${CASPEED_VERSION:-}"
if [ -z "$CASPEED_VERSION" ] && [ -r release.txt ]; then CASPEED_VERSION="$(tr -d '[:space:]' <release.txt)"; fi
if [ -z "$CASPEED_VERSION" ]; then CASPEED_VERSION="$(git rev-parse --short=7 HEAD)"; fi
CASPEED_OFFICIAL_SITE="${CASPEED_OFFICIAL_SITE:-}"
if [ -r site.txt ]; then CASPEED_OFFICIAL_SITE="$(<site.txt)"; fi

echo "Building debug binaries for all supported platforms in the Go toolchain container..."
make build TMP_ROOT="$TMP_ROOT" BIN_DIR="$BIN_DIR" GO_CACHE="$CASPEED_GO_CACHE" GO_BUILD="$CASPEED_GO_BUILD" \
  DOCKER_MEM="$CASPEED_INCUS_MEM" DOCKER_CPUS="$CASPEED_INCUS_CPUS" DOCKER_TIMEOUT="$CASPEED_INCUS_INSTALL_TIMEOUT" \
  VERSION="$CASPEED_VERSION" OFFICIAL_SITE="$CASPEED_OFFICIAL_SITE"

REMOTE_LIB=$(
  cat <<'REMOTE_LIB_EOF'
INTERNAL_NAME="${INTERNAL_NAME:-$PROJECT_NAME}"
INTERNAL_ORG="${INTERNAL_ORG:-$PROJECT_ORG}"
TEST_ROOT_BASE="${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME/runs"
mkdir -p "$TEST_ROOT_BASE"
TEST_ROOT="$(mktemp -d "$TEST_ROOT_BASE/$INTERNAL_NAME-XXXXXX")"
chmod 0700 "$TEST_ROOT"
__cleanup_test_root() { rm -r -- "$TEST_ROOT"; }
trap __cleanup_test_root EXIT INT TERM
FAILURES=0
__fail() { echo "FAILED: $*" >&2; FAILURES=$((FAILURES + 1)); }
__pass() { echo "PASS: $*"; }
__check() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then __pass "$d"; else __fail "$d"; fi; }
__check_not() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then __fail "$d"; else __pass "$d"; fi; }
__wait_for() { local n="$1" i; shift; for i in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

# A native service listens on the port the server saved in server.yml (a random 64xxx port; 80 is only the container default), so read it there
CONFIG_FILE="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/server.yml"
# Read only a direct child of server:, not nested ports such as server.cache.port.
__port() { awk '
  /^server:[[:space:]]*$/ {section=1; section_indent=match($0, /[^ ]/) - 1; child_indent=0; next}
  /^[^[:space:]#]/ {section=0}
  section && /^[[:space:]]*[^[:space:]#]/ {
    indent=match($0, /[^ ]/) - 1
    if (indent <= section_indent) {section=0; next}
    if (!child_indent) child_indent=indent
    if (indent == child_indent && $0 ~ /^[[:space:]]*port:/) {
      v=$2; gsub(/[^0-9,]/, "", v); sub(/,.*/, "", v); print v; exit
    }
  }
' "$CONFIG_FILE" 2>/dev/null; }
__api() { echo "http://localhost:$(__port)/api/$API_VERSION/server/healthz"; }
# The health helper asks for JSON: without an Accept header a curl client gets plain text and every jq check below would fail
__healthz() { curl -q -LSsf --connect-timeout 3 --max-time 10 -H 'Accept: application/json' "$(__api)"; }
__healthz_up() { __healthz | jq -e '.status' >/dev/null; }
__overlay() { __healthz | jq -r ".features.$1.$2"; }
__wait_overlay_value() {
    local network="$1" field="$2" expected="$3" seconds="$4" actual
    for _ in $(seq 1 "$seconds"); do
        actual="$(__overlay "$network" "$field")"
        [ "$actual" = "$expected" ] && return 0
        sleep 1
    done
    return 1
}

# One set of service helpers per init system; the test steps are identical for both
if [ "$INIT_MODE" = "systemd" ]; then
    UNIT_FILE="/etc/systemd/system/${INTERNAL_NAME}.service"
    __svc_active()  { systemctl is-active --quiet "$INTERNAL_NAME"; }
    __svc_enabled() { systemctl is-enabled --quiet "$INTERNAL_NAME"; }
    __svc_pid()     { systemctl show -p MainPID --value "$INTERNAL_NAME"; }
else
    UNIT_FILE="/etc/init.d/${INTERNAL_NAME}"
    __svc_active()  { rc-service "$INTERNAL_NAME" status 2>&1 | grep -- started >/dev/null; }
    __svc_enabled() { rc-update show default | grep -w -- "$INTERNAL_NAME" >/dev/null; }
    __svc_pid()     { cat "/var/run/${INTERNAL_ORG}/${INTERNAL_NAME}/${INTERNAL_NAME}.pid"; }
fi
__svc_stopped() { ! __svc_active; }
REMOTE_LIB_EOF
)

REMOTE_MAIN=$(
  cat <<'REMOTE_MAIN_EOF'
echo "=== [$INIT_MODE] Init system identity ==="
if [ "$INIT_MODE" = "systemd" ]; then
    __check "PID 1 is systemd" test "$(</proc/1/comm)" = "systemd"
else
    __check "OpenRC is running" test -d /run/openrc
    __check "no systemd in this container" test ! -d /run/systemd/system
fi

echo "=== Version Check ==="
${PROJECT_NAME} --version

echo "=== Help Check ==="
${PROJECT_NAME} --help

echo "=== Binary Info ==="
ls -lh /usr/local/bin/${PROJECT_NAME}
file /usr/local/bin/${PROJECT_NAME}

echo "=== First-run administrator setup API ==="
"$PROJECT_NAME" --address 127.0.0.1 --port 64580 --mode development >"$TEST_ROOT/server.log" 2>&1 &
PRESETUP_PID=$!
PRESETUP_READY=0
for _ in $(seq 1 60); do
    if curl -q --connect-timeout 2 --max-time 5 -fsS "http://127.0.0.1:64580/api/$API_VERSION/server/healthz" >/dev/null 2>&1; then PRESETUP_READY=1; break; fi
    sleep 1
done
if [ "$PRESETUP_READY" -ne 1 ]; then
    __fail "first-run server did not become ready"
else
    SETUP_TOKEN="$(script -qefc "$PROJECT_NAME --maintenance setup-token" /dev/null </dev/null | sed -n 's/^Setup token (shown once): //p' | tr -d '\r')"
    if [ -z "$SETUP_TOKEN" ]; then
        __fail "setup token could not be rotated through the root-only TTY command"
    else
        SETUP_URL="http://127.0.0.1:64580/api/$API_VERSION/server/administration/setup"
        SETUP_OK=1
        if ! curl -q --connect-timeout 3 --max-time 20 -fsS -X POST -c "$TEST_ROOT/cookies.txt" -b "$TEST_ROOT/cookies.txt" \
            -H "Accept: application/json" -H "Authorization: Bearer $SETUP_TOKEN" \
            "$SETUP_URL/verify" -o "$TEST_ROOT/setup-verify.json"; then __fail "setup token verification"; SETUP_OK=0; fi
        if [ "$SETUP_OK" -eq 1 ] && ! curl -q --connect-timeout 3 --max-time 20 -fsS -b "$TEST_ROOT/cookies.txt" \
            -H 'Accept: application/json' -H "Authorization: Bearer $SETUP_TOKEN" \
            -H 'Content-Type: application/json' \
            -d '{"admin_username":"testoperator","admin_email":"admin@example.test","admin_password":"Strong-Test-Password-782!"}' \
            "$SETUP_URL/account" -o "$TEST_ROOT/setup-account.json"; then __fail "setup account creation"; SETUP_OK=0; fi
        if [ "$SETUP_OK" -eq 1 ] && ! curl -q --connect-timeout 3 --max-time 20 -fsS -b "$TEST_ROOT/cookies.txt" \
            -H 'Accept: application/json' -H "Authorization: Bearer $SETUP_TOKEN" \
            -X POST "$SETUP_URL/token" -o "$TEST_ROOT/setup-token.json"; then
            __fail "setup API token creation"
            SETUP_OK=0
        fi
        if [ "$SETUP_OK" -eq 1 ] && ! curl -q --connect-timeout 3 --max-time 20 -fsS -b "$TEST_ROOT/cookies.txt" -H 'Accept: application/json' -H 'Content-Type: application/json' \
            -H "Authorization: Bearer $SETUP_TOKEN" \
            -d '{"app_name":"CasSpeed Test","domain":"localhost","mode":"development","timezone":"UTC"}' \
            "$SETUP_URL/config" -o "$TEST_ROOT/setup-config.json"; then __fail "setup configuration"; SETUP_OK=0; fi
        if [ "$SETUP_OK" -eq 1 ] && ! curl -q --connect-timeout 3 --max-time 20 -fsS -b "$TEST_ROOT/cookies.txt" -H 'Accept: application/json' -H 'Content-Type: application/json' \
            -H "Authorization: Bearer $SETUP_TOKEN" \
            -d '{"enable_2fa":false,"backup_encryption_password":""}' \
            "$SETUP_URL/security" -o "$TEST_ROOT/setup-security.json"; then
            __fail "setup security settings"
            SETUP_OK=0
        fi
        if [ "$SETUP_OK" -eq 1 ] && ! curl -q --connect-timeout 3 --max-time 20 -fsS -b "$TEST_ROOT/cookies.txt" -H 'Accept: application/json' -H 'Content-Type: application/json' \
            -H "Authorization: Bearer $SETUP_TOKEN" \
            -d '{"enable_ssl":false,"enable_users":true}' "$SETUP_URL/services" -o "$TEST_ROOT/setup-services.json"; then __fail "setup service settings"; SETUP_OK=0; fi
        ADMIN_TOKEN="$(jq -er '.api_token' "$TEST_ROOT/setup-token.json" 2>/dev/null || true)"
        if [ "$SETUP_OK" -eq 1 ] && [ -n "$ADMIN_TOKEN" ] && curl -q --connect-timeout 3 --max-time 20 -fsS -b "$TEST_ROOT/cookies.txt" \
            -H 'Accept: application/json' -H "Authorization: Bearer $SETUP_TOKEN" \
            -X POST "$SETUP_URL/complete" -o "$TEST_ROOT/setup-complete.json" &&
            jq -e '.success == true' "$TEST_ROOT/setup-complete.json" >/dev/null; then
            __pass "first-run setup created the administrator and API token"
        else
            __fail "setup completion"
        fi
    fi
fi
kill "$PRESETUP_PID" >/dev/null 2>&1 || true
wait "$PRESETUP_PID" 2>/dev/null || true
PRESETUP_PID=""

# Keep the speed-test smoke isolated from the production request budget; AI.md
# currently gives repeated measurement uploads no separate request allowance.
INTEGRATION_DROPIN="${CONFIG_FILE%/*}/server.d/zzz-incus-test.yml"
mkdir -p "${INTEGRATION_DROPIN%/*}"
cat > "$INTEGRATION_DROPIN" <<'EOF'
test:
  default_duration: 1
server:
  tor:
    expose: true
  rate_limit:
    read:
      requests: 1000
      window: 60
    write:
      requests: 1000
      window: 60
    health:
      requests: 1000
      window: 60
    global_burst: 5000
EOF
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "$INTEGRATION_DROPIN"
chmod 0600 "$INTEGRATION_DROPIN"

echo "=== [$INIT_MODE] Service install (--service --install also enables and starts) ==="
${PROJECT_NAME} --service --install
__check "service file installed at ${UNIT_FILE}" test -f "$UNIT_FILE"
if [ "$INIT_MODE" = "openrc" ]; then
    __check "init script starts with #!/sbin/openrc-run" sh -c "head -1 '$UNIT_FILE' | grep -- '^#!/sbin/openrc-run' >/dev/null"
    __check "init script is executable" test -x "$UNIT_FILE"
    __check_not "init script is not a SysV script" grep -q -- 'BEGIN INIT INFO' "$UNIT_FILE"
fi
__check "service enabled at boot" __svc_enabled
__check "service active after install" __wait_for 30 __svc_active
__check "health endpoint answers after install" __wait_for 60 __healthz_up
__check "service account exists" getent passwd "$INTERNAL_NAME"
__check "server runs as the service account after the privilege drop" test "$(stat -c %U /proc/$(__svc_pid))" = "$INTERNAL_NAME"

echo "=== [$INIT_MODE] Service restart ==="
OLD_PID=$(__svc_pid)
${PROJECT_NAME} --service restart
__check "service active after restart" __wait_for 30 __svc_active
__check "health endpoint answers after restart" __wait_for 60 __healthz_up
__check "restart replaced the process" test "$(__svc_pid)" != "$OLD_PID"

echo "=== [$INIT_MODE] Service stop and start ==="
${PROJECT_NAME} --service stop
__check "service stopped" __wait_for 30 __svc_stopped
__check_not "health endpoint is down while stopped" curl -q -LSsf --max-time 3 "$(__api)"
${PROJECT_NAME} --service start
__check "service active after start" __wait_for 30 __svc_active
__check "health endpoint answers after start" __wait_for 60 __healthz_up

echo "=== API Endpoint Tests ==="
curl -q --connect-timeout 3 --max-time 20 -LSsf "$(__api)" || __fail "health API JSON"
curl -q --connect-timeout 3 --max-time 20 -LSsf "$(__api).txt" || __fail "health API text suffix"
curl -q --connect-timeout 3 --max-time 20 -LSsf -H 'Accept: application/json' "$(__api)" || __fail "health API JSON Accept"
curl -q --connect-timeout 3 --max-time 20 -LSsf -H 'Accept: text/plain' "$(__api)" || __fail "health API text Accept"

echo "=== Open API Smoke Test ==="
# No token needed for the public endpoints; MCP, metrics and token routes are checked separately (a missing token answers 401)
if curl -q --connect-timeout 3 --max-time 20 -LSsf \
    -H 'Accept: application/json' "http://localhost:$(__port)/server/healthz" |
    grep -- '"status"' >/dev/null; then
    __pass "Health endpoint works"
else
    __fail "Health endpoint"
fi

CONF_ROOT="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}"
OPERATOR_TOKEN="$(awk '
    /^server:[[:space:]]*$/ { in_server=1; next }
    in_server && /^    token:/ {
        sub(/^    token:[[:space:]]*/, "")
        print
        exit
    }
' "$CONF_ROOT/secrets.yml" 2>/dev/null || true)"
if [ -z "$OPERATOR_TOKEN" ]; then __fail "operator token is missing from secrets.yml"; fi

echo "=== Binary Rename Tests ==="
# Binaries show the ACTUAL name in --help/--version (not hardcoded)
cp "/usr/local/bin/${PROJECT_NAME}" "$TEST_ROOT/renamed-server"
chmod +x "$TEST_ROOT/renamed-server"
if "$TEST_ROOT/renamed-server" --help 2>&1 | grep -- 'renamed-server' >/dev/null; then
    __pass "Server binary rename works (--help shows actual name)"
else
    __fail "Server --help does not show renamed binary name"
fi

echo "=== Client Tests (if exists) ==="
if [ -f /usr/local/bin/${PROJECT_NAME}-cli ]; then
    ${PROJECT_NAME}-cli --version || __fail "CLI --version"
    ${PROJECT_NAME}-cli --help || __fail "CLI --help"

    cp "/usr/local/bin/${PROJECT_NAME}-cli" "$TEST_ROOT/renamed-cli"
    chmod +x "$TEST_ROOT/renamed-cli"
    if "$TEST_ROOT/renamed-cli" --help 2>&1 | grep -- 'renamed-cli' >/dev/null; then
        __pass "CLI binary rename works"
    else
        __fail "CLI --help does not show renamed binary name"
    fi

    echo '--- CLI Full Functionality Tests ---'
    CLI_HEALTH="$("${PROJECT_NAME}-cli" --server "http://localhost:$(__port)" health 2>"$TEST_ROOT/cli-health.err")" || CLI_HEALTH=""
    if [ -n "$CLI_HEALTH" ]; then __pass "CLI health"; else __fail "CLI health"; fi
    if "${PROJECT_NAME}-cli" --server "http://localhost:$(__port)" test \
        >"$TEST_ROOT/cli-test.out" 2>"$TEST_ROOT/cli-test.err" &&
        grep -q -- '^Test ' "$TEST_ROOT/cli-test.out"; then
        __pass "CLI authenticated speed test"
    else
        __fail "CLI authenticated speed test"
    fi
else
    echo 'client not installed - skipping'
fi

echo "=== Agent Tests (if exists) ==="

echo "=== [$INIT_MODE] Tor hidden service (tor is installed in this container) ==="
DATA_ROOT="/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"
CONF_ROOT="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}"
__check "tor binary is installed" command -v tor
__check "features.tor.enabled is true" test "$(__overlay tor enabled)" = "true"
case "$(__overlay tor status)" in
    disabled|starting|healthy|unavailable) __pass "features.tor.status is one of the four contract words" ;;
    *) __fail "features.tor.status is not one of the four contract words" ;;
esac
# Bootstrap needs outbound network. REQUIRE_OVERLAY=1 makes a missing network a failure instead of a SKIP.
for _ in $(seq 1 "${CASPEED_TOR_WAIT:-300}"); do [ "$(__overlay tor status)" = "healthy" ] && break; sleep 1; done
if [ "$(__overlay tor status)" = "healthy" ]; then
    if [[ "$(__overlay tor hostname)" =~ ^[a-z2-7]{56}\.onion$ ]]; then __pass "tor hostname is a v3 onion address"; else __fail "tor hostname is not a v3 onion address"; fi
    __check "features.tor.running is true" test "$(__overlay tor running)" = "true"
    __check "checks.tor is ok" test "$(__healthz | jq -r '.checks.tor')" = "ok"
    __check "onion hostname file persisted" test -s "${DATA_ROOT}/tor/site/hostname"
    for d in "${CONF_ROOT}/tor" "${DATA_ROOT}/tor" "${DATA_ROOT}/tor/site"; do
        __check "$d is mode 700" test "$(stat -c %a "$d")" = "700"
    done
elif [ "${REQUIRE_OVERLAY:-0}" = "1" ]; then
    __fail "Tor did not become healthy within ${CASPEED_TOR_WAIT:-300}s"
else
    echo "SKIP: Tor did not bootstrap within ${CASPEED_TOR_WAIT:-300}s (no outbound network?). The contract is still checked." >&2
    case "$(__overlay tor status)" in
        starting) __check "starting maps to checks.tor ok" test "$(__healthz | jq -r '.checks.tor')" = "ok" ;;
        unavailable) __check "unavailable maps to checks.tor degraded" test "$(__healthz | jq -r '.checks.tor')" = "degraded" ;;
        *) __fail "Tor is neither starting nor unavailable while not healthy" ;;
    esac
fi
if __healthz | grep -Eq -- '/(etc|var|home|config|data)/'; then __fail "health response leaks a filesystem path"; else __pass "health response carries no filesystem path"; fi

echo "=== [$INIT_MODE] Tor missing binary (must be disabled, never an error) ==="
__tor_disabled() { [ "$(__overlay tor enabled)" = "false" ]; }
TOR_BINS="$(type -aP tor 2>/dev/null | sort -u || true)"
if [ -z "$TOR_BINS" ]; then
    __fail "tor executable could not be resolved from PATH"
else
TOR_BIN_PATHS="$(
    {
        printf '%s\n' "$TOR_BINS"
        while IFS= read -r binary; do readlink -f "$binary" 2>/dev/null || true; done <<< "$TOR_BINS"
    } | sed '/^$/d' | sort -u
)"
while IFS= read -r binary; do
    if [ -e "$binary" ] || [ -L "$binary" ]; then mv -- "$binary" "${binary}.incus-hidden"; fi
done <<< "$TOR_BIN_PATHS"
if command -v tor >/dev/null 2>&1; then __fail "tor remains discoverable on PATH after hiding its executable"; fi
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
if ! __wait_for 30 __tor_disabled; then __fail "Tor did not settle to disabled without its binary"; fi
__check "enabled is false without the binary" test "$(__overlay tor enabled)" = "false"
__check "running is false" test "$(__overlay tor running)" = "false"
__check "status is disabled" test "$(__overlay tor status)" = "disabled"
__check "hostname is empty" test -z "$(__overlay tor hostname)"
__check "checks.tor is omitted" test "$(__healthz | jq '(.checks | has("tor"))')" = "false"
while IFS= read -r binary; do
    if [ -e "${binary}.incus-hidden" ] || [ -L "${binary}.incus-hidden" ]; then mv -- "${binary}.incus-hidden" "$binary"; fi
done <<< "$TOR_BIN_PATHS"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
fi

echo "=== [$INIT_MODE] I2P (off by default in a system container, i2pd is installed) ==="
__check "i2pd binary is installed" command -v i2pd
__check "server.yml is 0600 after start" test "$(stat -c %a "${CONF_ROOT}/server.yml")" = "600"
__check "features.i2p.enabled is false by default in a system container" test "$(__overlay i2p enabled)" = "false"
__check "status is disabled by default" test "$(__overlay i2p status)" = "disabled"
__check "hostname is empty by default" test -z "$(__overlay i2p hostname)"
__check "checks.i2p is omitted by default" test "$(__healthz | jq '(.checks | has("i2p"))')" = "false"

echo "=== [$INIT_MODE] I2P enabled by a drop-in (opt-in, i2pd is installed) ==="
mkdir -p "${CONF_ROOT}/server.d"
printf 'server:\n  i2p:\n    enabled: true\n    expose: true\n' > "${CONF_ROOT}/server.d/zzz-incus-i2p.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${CONF_ROOT}/server.d" "${CONF_ROOT}/server.d/zzz-incus-i2p.yml"
chmod 0700 "${CONF_ROOT}/server.d"
chmod 0600 "${CONF_ROOT}/server.d/zzz-incus-i2p.yml"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "features.i2p.enabled is true after opting in" test "$(__overlay i2p enabled)" = "true"
case "$(__overlay i2p status)" in
    starting|healthy|unavailable) __pass "features.i2p.status is a contract word for an enabled network" ;;
    *) __fail "features.i2p.status is not valid for an enabled network" ;;
esac
for _ in $(seq 1 "${CASPEED_I2P_WAIT:-600}"); do [ "$(__overlay i2p status)" = "healthy" ] && break; sleep 1; done
__check "features.i2p.provider is i2pd after provider resolution" __wait_overlay_value i2p provider i2pd 60
if [ "$(__overlay i2p status)" = "healthy" ]; then
    if [[ "$(__overlay i2p hostname)" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]]; then __pass "i2p hostname is a .b32.i2p address"; else __fail "i2p hostname is not a .b32.i2p address"; fi
    __check "features.i2p.running is true" test "$(__overlay i2p running)" = "true"
    __check "checks.i2p is ok" test "$(__healthz | jq -r '.checks.i2p')" = "ok"
    __check "destination key persisted" sh -c "find '${DATA_ROOT}/i2p/site' -type f -size +0 | grep -- . >/dev/null"
elif [ "${REQUIRE_OVERLAY:-0}" = "1" ]; then
    __fail "I2P did not become healthy within ${CASPEED_I2P_WAIT:-600}s"
else
    echo "SKIP: I2P did not build tunnels within ${CASPEED_I2P_WAIT:-600}s (no outbound network?). The contract is still checked." >&2
fi
if __healthz | grep -Eq -- '/(etc|var|home|config|data)/'; then __fail "health response leaks a filesystem path"; else __pass "health response carries no filesystem path"; fi

echo "=== [$INIT_MODE] I2P missing provider (enabled by the drop-in, no i2pd: disabled, never an error) ==="
I2PD_BINS="$(type -aP i2pd 2>/dev/null | sort -u || true)"
if [ -z "$I2PD_BINS" ]; then
    __fail "i2pd executable could not be resolved from PATH"
else
while IFS= read -r binary; do
    if [ -e "$binary" ] || [ -L "$binary" ]; then mv -- "$binary" "${binary}.incus-hidden"; fi
done <<< "$I2PD_BINS"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
__check "enabled is false without a provider" __wait_overlay_value i2p enabled false 60
__check "status is disabled" __wait_overlay_value i2p status disabled 60
__check "provider is none" test "$(__overlay i2p provider)" = "none"
__check "checks.i2p is omitted" test "$(__healthz | jq '(.checks | has("i2p"))')" = "false"
while IFS= read -r binary; do
    if [ -e "${binary}.incus-hidden" ] || [ -L "${binary}.incus-hidden" ]; then mv -- "${binary}.incus-hidden" "$binary"; fi
done <<< "$I2PD_BINS"
rm -- "${CONF_ROOT}/server.d/zzz-incus-i2p.yml"
${PROJECT_NAME} --service restart
__wait_for 60 __healthz_up
fi

echo "=== Operator token rejection checks ==="
OPERATOR_ROUTE="http://localhost:$(__port)/api/$API_VERSION/server/administration/security/settings"
for auth_case in missing wrong real query; do
    case "$auth_case" in
        missing) status="$(curl -q --connect-timeout 3 --max-time 20 -sS -o /dev/null -w '%{http_code}' "$OPERATOR_ROUTE")" || status=000; expected=401 ;;
        wrong)
            status="$(curl -q --connect-timeout 3 --max-time 20 -sS -o /dev/null \
                -w '%{http_code}' -H 'Authorization: Bearer adm_invalid' \
                "$OPERATOR_ROUTE")" || status=000
            expected=401
            ;;
        real)
            status="$(curl -q --connect-timeout 3 --max-time 20 -sS -o /dev/null \
                -w '%{http_code}' -H "Authorization: Bearer $OPERATOR_TOKEN" \
                "$OPERATOR_ROUTE")" || status=000
            expected=200
            ;;
        query) status="$(curl -q --connect-timeout 3 --max-time 20 -sS -o /dev/null -w '%{http_code}' "$OPERATOR_ROUTE?token=$OPERATOR_TOKEN")" || status=000; expected=401 ;;
    esac
    if [ "$status" = "$expected" ]; then
        __pass "operator-token $auth_case route status $status"
    else
        __fail "operator-token $auth_case route status $status (expected $expected)"
    fi
done
if "${PROJECT_NAME}-cli" --server "http://localhost:$(__port)" --token adm_invalid history >"$TEST_ROOT/cli-bad-token.out" 2>"$TEST_ROOT/cli-bad-token.err"; then
    __fail "CLI rejects invalid token"
elif [ -s "$TEST_ROOT/cli-bad-token.err" ] && [ ! -s "$TEST_ROOT/cli-bad-token.out" ]; then
    __pass "CLI invalid-token failure is reported on stderr"
else
    __fail "CLI invalid-token failure does not produce a stderr-only diagnostic"
fi

[ "$FAILURES" -eq 0 ] || { echo "$FAILURES check(s) failed" >&2; exit 1; }
echo "=== [$INIT_MODE] Main tests passed ==="
REMOTE_MAIN_EOF
)

REMOTE_AFTER=$(
  cat <<'REMOTE_AFTER_EOF'
echo "=== [$INIT_MODE] Boot persistence (container was restarted) ==="
__check "service still enabled after reboot" __svc_enabled
__check "service came back after reboot" __wait_for 120 __svc_active
__check "health endpoint answers after reboot" __wait_for 120 __healthz_up

echo "=== [$INIT_MODE] Service disable (keeps the service file) ==="
${PROJECT_NAME} --service --disable
__check_not "service not enabled after --disable" __svc_enabled
__check "service not active after --disable" __wait_for 30 __svc_stopped
__check "service file kept after --disable" test -f "$UNIT_FILE"

echo "=== [$INIT_MODE] Service re-install ==="
${PROJECT_NAME} --service --install
__check "service enabled again" __svc_enabled
__check "service active again" __wait_for 30 __svc_active
__check "health endpoint answers again" __wait_for 60 __healthz_up

echo "=== [$INIT_MODE] Service uninstall (confirmation prompt answered with y) ==="
printf 'y\n' | ${PROJECT_NAME} --service --uninstall
__check_not "service file removed" test -e "$UNIT_FILE"
__check_not "service not enabled" __svc_enabled
__check "service not active" __wait_for 30 __svc_stopped
__check_not "data directory removed" test -d "/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"

[ "$FAILURES" -eq 0 ] || { echo "$FAILURES check(s) failed" >&2; exit 1; }
echo "=== [$INIT_MODE] All tests passed ==="
REMOTE_AFTER_EOF
)

# Every exec step has a ceiling: iexec SECONDS CONTAINER COMMAND...
__iexec() {
  local secs="$1" container="$2"
  shift 2
  timeout "$secs" incus exec "$container" -- "$@"
}

# Run a script inside the container with the init mode and project names
# Every script fragment is its own argument: printf puts a newline after each one, because $(cat <<EOF) strips the trailing newline of a heredoc
__remote() {
  local container="$1" init="$2"
  shift 2
  printf '%s\n' "$@" | timeout "$CASPEED_INCUS_RUN_TIMEOUT" incus exec "$container" -- env INIT_MODE="$init" PROJECT_NAME="$PROJECT_NAME" PROJECT_ORG="$PROJECT_ORG" \
    INTERNAL_NAME="$INTERNAL_NAME" INTERNAL_ORG="$INTERNAL_ORG" API_VERSION="$API_VERSION" NO_COLOR=1 REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" \
    CASPEED_TOR_WAIT="${CASPEED_TOR_WAIT:-300}" CASPEED_I2P_WAIT="${CASPEED_I2P_WAIT:-600}" bash -s
}

# Wait until the container accepts commands, its init system finished booting and the network is up
__wait_boot() {
  local container="$1" init="$2" i state
  for i in $(seq 1 60); do
    __iexec "$CASPEED_INCUS_OP_TIMEOUT" "$container" true 2>/dev/null && break
    sleep 1
  done
  if [ "$init" = "systemd" ]; then
    # "degraded" is normal in a container; only "starting" means boot is unfinished
    for i in $(seq 1 90); do
      state=$(__iexec "$CASPEED_INCUS_OP_TIMEOUT" "$container" systemctl is-system-running 2>/dev/null || true)
      [ -n "$state" ] && [ "$state" != "starting" ] && break
      sleep 1
    done
  else
    for i in $(seq 1 60); do
      __iexec "$CASPEED_INCUS_OP_TIMEOUT" "$container" test -d /run/openrc 2>/dev/null && break
      sleep 1
    done
  fi
  for ((i = 0; i < 60; i++)); do
    __iexec "$CASPEED_INCUS_OP_TIMEOUT" "$container" sh -c 'ip route | grep -- "^default" >/dev/null' 2>/dev/null && break
    sleep 1
  done
}

__run_mode() {
  local init="$1" image container
  if [ "$init" = "systemd" ]; then image="$INCUS_IMAGE_SYSTEMD"; else image="$INCUS_IMAGE_OPENRC"; fi
  container="${CONTAINER_PREFIX}-${init}"
  CONTAINERS+=("$container")

  echo "=== [$init] Launching Incus container ($image) ==="
  incus launch "$image" "$container" -c limits.cpu="$CASPEED_INCUS_CPUS" -c limits.memory="$CASPEED_INCUS_MEM" -c limits.cpu.priority="$CASPEED_INCUS_CPU_PRIORITY"
  __wait_boot "$container" "$init"

  echo "=== [$init] Installing test tools, tor and i2pd ==="
  if [ "$init" = "systemd" ]; then
    __iexec "$CASPEED_INCUS_INSTALL_TIMEOUT" "$container" bash -c '
      set -e
      apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl jq file tor i2pd util-linux
    ' >/dev/null
    # The distro tor/i2pd services are NOT what is tested: the server runs its own dedicated, isolated instances (PART 32)
    __iexec "$CASPEED_INCUS_OP_TIMEOUT" "$container" systemctl disable --now tor.service tor@default.service i2pd.service 2>/dev/null || true
  else
    __iexec "$CASPEED_INCUS_INSTALL_TIMEOUT" "$container" sh -c 'apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates util-linux-misc' >/dev/null
    __iexec "$CASPEED_INCUS_OP_TIMEOUT" "$container" sh -c 'rc-service tor stop; rc-service i2pd stop; rc-update del tor; rc-update del i2pd' 2>/dev/null || true
  fi

  echo "=== [$init] Copying binaries to container ==="
  incus file push "${BIN_DIR}/${PROJECT_NAME}" "$container/usr/local/bin/"
  __iexec "$CASPEED_INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}"
  if [ -f "${BIN_DIR}/${PROJECT_NAME}-cli" ]; then
    incus file push "${BIN_DIR}/${PROJECT_NAME}-cli" "$container/usr/local/bin/"
    __iexec "$CASPEED_INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}-cli"
  fi
  if [ -f "${BIN_DIR}/${PROJECT_NAME}-agent" ]; then
    incus file push "${BIN_DIR}/${PROJECT_NAME}-agent" "$container/usr/local/bin/"
    __iexec "$CASPEED_INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}-agent"
  fi

  echo "=== [$init] Running tests in Incus ==="
  __remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_MAIN"

  echo "=== [$init] Restarting the container (boot persistence) ==="
  incus restart "$container"
  __wait_boot "$container" "$init"
  __remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_AFTER"
}

# One container per init system, run one after the other (never in parallel)
__run_mode_list() {
  local init
  for init in $MODES; do
    __run_mode "$init"
  done
}
__run_mode_list

echo "Incus tests completed successfully ($MODES)"

# ex: ts=2 sw=2 et filetype=sh
