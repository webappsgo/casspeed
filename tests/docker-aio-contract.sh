#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612260329-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  MIT
# @@ReadME           :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Wednesday, December 23, 2026 03:52 EST
# @@File             :  docker-aio-contract.sh
# @@Description      :  Verify the all-in-one Docker image contract
# @@Changelog        :  Match the app executable without matching the process scanner itself
# @@TODO             :  None
# @@Other            :  REQUIRE_OVERLAY=1 requires Tor bootstrap to become healthy
# @@Resource         :  Docker, curl, jq
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
VERSION="202612260329-git"
RUN_USER="${USER:-$(id -un)}"
SET_UID="${UID}"
SCRIPT_SRC_DIR="${BASH_SOURCE%/*}"
export APPNAME VERSION RUN_USER SET_UID SCRIPT_SRC_DIR
set -eo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "Usage: $APPNAME IMAGE" >&2
  exit 64
fi
if ! command -v docker >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
  echo 'ERROR: docker, curl, and jq are required for the AIO image contract' >&2
  exit 69
fi

image="$1"
name="casspeed-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
image_check_name="casspeed-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
required_overlay="${REQUIRE_OVERLAY:-0}"
if [ "$required_overlay" != 0 ] && [ "$required_overlay" != 1 ]; then
  echo 'ERROR: REQUIRE_OVERLAY must be 0 or 1' >&2
  exit 64
fi
if ! docker image inspect "$image" >/dev/null 2>&1; then
  docker pull "$image"
fi
docker image inspect "$image" --format '{{json .Config.ExposedPorts}}' | jq -e 'keys == ["80/tcp"]' >/dev/null || {
  echo 'ERROR: AIO image must expose only port 80/tcp' >&2
  exit 1
}
__cleanup() {
  if docker container inspect "$name" >/dev/null 2>&1; then docker rm -f -- "$name" >/dev/null; fi
}
__log_tor_diagnostics() {
  docker logs "$name" >&2
  docker exec "$name" sh -c '
    tor_log=/data/log/casspeed/tor.log
    if [ -f "$tor_log" ]; then
      printf "%s\n" "--- $tor_log ---" >&2
      tail -n 120 "$tor_log" >&2
    fi
    printf "%s\n" "--- Tor hidden-service files ---" >&2
    for path in /data/casspeed/tor/site /data/casspeed/tor/site/hostname /data/casspeed/tor/site/hs_ed25519_secret_key /data/casspeed/tor/site/hs_ed25519_public_key; do
      if [ -e "$path" ]; then ls -ld "$path" >&2; else printf "missing: %s\n" "$path" >&2; fi
    done
    if [ -f /data/casspeed/tor/site/hostname ]; then
      printf "%s\n" "--- Tor hostname ---" >&2
      cat /data/casspeed/tor/site/hostname >&2
    fi
    if [ -f /config/casspeed/tor/torrc ]; then
      printf "%s\n" "--- effective Tor paths ---" >&2
      grep -E "^(DataDirectory|HiddenServiceDir|ControlPortWriteToFile) " /config/casspeed/tor/torrc >&2
    fi
    if [ -f /data/log/app.log ]; then
      printf "%s\n" "--- app Tor messages ---" >&2
      grep -iE "tor|onion" /data/log/app.log | tail -n 80 >&2 || true
    fi
  ' || true
}
trap __cleanup EXIT INT TERM

docker run --rm --no-healthcheck --name "$image_check_name" \
  --memory=1g --cpus=1 --cpu-shares=256 --entrypoint sh "$image" \
  -c 'for c in bash curl tor i2pd tini; do command -v "$c" || exit 1; done' >/dev/null || {
  echo 'ERROR: AIO image is missing a required runtime command' >&2
  exit 1
}
docker run -d --no-healthcheck --name "$name" --memory=8g --cpus=2 --cpu-shares=256 -p 127.0.0.1::80 -e LISTEN=0.0.0.0 -e PORT=80 "$image" >/dev/null
port="$(docker port "$name" 80/tcp | sed -E 's|.*:||')"

deadline=$((SECONDS + 180))
tor_ready=0
tor_status=""
database_ready=0
cache_ready=0
http_ready=0
while ((SECONDS < deadline)); do
  if ! docker inspect -f '{{.State.Running}}' "$name" | grep -qx -- true; then
    docker logs "$name" >&2
    echo 'ERROR: AIO container stopped during startup' >&2
    exit 1
  fi
  docker exec "$name" /usr/local/lib/postgresql-bin/pg_isready -h /run/postgresql >/dev/null 2>&1 && database_ready=1
  docker exec "$name" /usr/bin/valkey-cli -s /run/valkey/valkey.sock ping 2>/dev/null | grep -qx -- PONG && cache_ready=1
  body="$(curl -q -fsS --max-time 3 -H 'Accept: application/json' "http://127.0.0.1:${port}/api/v1/server/healthz" 2>/dev/null || true)"
  if [ -n "$body" ]; then
    http_ready=1
    tor_status="$(printf '%s' "$body" | jq -r '.features.tor.status // empty' 2>/dev/null || true)"
    if [ "$tor_status" = healthy ]; then tor_ready=1; fi
  fi
  if [ "$database_ready" -eq 1 ] && [ "$cache_ready" -eq 1 ] && [ "$http_ready" -eq 1 ] && [ "$tor_ready" -eq 1 ]; then break; fi
  sleep 1
done

if [ "$database_ready" -ne 1 ] || [ "$cache_ready" -ne 1 ] || [ "$http_ready" -ne 1 ]; then
  docker logs "$name" >&2
  docker exec "$name" sh -c '
    for log in /data/log/app.log /data/log/postgres/postgresql.log /data/log/valkey/valkey.log; do
      if [ -f "$log" ]; then
        printf "%s\n" "--- $log ---" >&2
        tail -n 80 "$log" >&2
      fi
    done
  ' || true
  echo 'ERROR: AIO database, cache, or HTTP readiness failed' >&2
  exit 1
fi
if [ "$tor_ready" -ne 1 ]; then
  printf 'Final health payload: %s\n' "$body" >&2
  if [ "$tor_status" = error ] || { [ "$tor_status" != starting ] && [ "$tor_status" != unavailable ]; }; then
    __log_tor_diagnostics
    echo "ERROR: unexpected Tor health status '$tor_status'" >&2
    exit 1
  fi
  if [ "$required_overlay" = 1 ]; then
    __log_tor_diagnostics
    echo "ERROR: Tor did not become healthy within 180 seconds (status '$tor_status')" >&2
    exit 1
  fi
  if docker exec "$name" curl -q -fsS --connect-timeout 5 --max-time 8 https://example.com/ >/dev/null 2>&1; then
    __log_tor_diagnostics
    echo "ERROR: outbound network is available but Tor did not become healthy (status '$tor_status')" >&2
    exit 1
  fi
  echo 'SKIP: no outbound network' >&2
fi

password_mode="$(docker exec --user postgres "$name" stat -c %a /data/db/postgres/app-password)"
if [ "$password_mode" != 600 ]; then
  echo "ERROR: PostgreSQL app-password mode is $password_mode, expected 600" >&2
  exit 1
fi

docker exec "$name" bash -ec '
test "$(id -u casspeed)" = 899
test "$(stat -c %a /run/valkey)" = 2770
test "$(stat -c %g /run/valkey)" = 899
test "$(/usr/bin/valkey-cli -s /run/valkey/valkey.sock ping)" = PONG
test "$(supervisorctl -c /etc/supervisor/supervisord.conf status | grep -c -- RUNNING)" = 3
'

docker exec --user 899 "$name" bash -ec '
app_pid=""
for executable in /proc/[0-9]*/exe; do
  pid="${executable#/proc/}"
  pid="${pid%/exe}"
  target="$(readlink "$executable" 2>/dev/null || true)"
  if [ "$target" = /usr/local/bin/casspeed ]; then app_pid="$pid"; break; fi
done
if [ -z "$app_pid" ]; then
  echo "ERROR: application process is not visible to its service identity" >&2
  exit 1
fi
uid_line=$(grep ^Uid: /proc/$app_pid/status)
set -- $uid_line
if [ "$2" != 899 ]; then
  echo "ERROR: application process UID is $2, expected 899" >&2
  exit 1
fi
'

docker stop -t 30 "$name" >/dev/null
exit_code="$(docker inspect -f '{{.State.ExitCode}}' "$name")"
if [ "$exit_code" != 0 ]; then
  docker logs "$name" >&2
  echo "ERROR: AIO container did not shut down cleanly (exit $exit_code)" >&2
  exit 1
fi
echo 'PASS: AIO services, socket permissions, service identity, and clean shutdown'
# - - - - - - - - - - - - - - - - - - - - - - - - -
# ex: ts=2 sw=2 et filetype=sh
