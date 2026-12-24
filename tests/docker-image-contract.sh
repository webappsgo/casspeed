#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612010001-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Tuesday, December 1, 2026 14:00 EST
# @@File             :  docker-image-contract.sh
# @@Description      :  Verify required runtime tools and Tor health for a built image
# @@Changelog        :  Add shared standard/devel image runtime checks for all CI providers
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
VERSION="202612010001-git"
RUN_USER="${USER:-$(id -un)}"
SET_UID="${UID}"
export APPNAME VERSION RUN_USER SET_UID
set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "Usage: $APPNAME IMAGE" >&2
  exit 64
fi

DOCKER_IMAGE_CONTRACT_IMAGE="$1"
DOCKER_IMAGE_CONTRACT_TIMEOUT=180
DOCKER_IMAGE_CONTRACT_REQUIRED="${REQUIRE_OVERLAY:-0}"
DOCKER_IMAGE_CONTRACT_NAME="casspeed-$(openssl rand -hex 4)"
DOCKER_IMAGE_CONTRACT_PACKAGE_NAME="casspeed-$(openssl rand -hex 4)"

if ! command -v docker >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
  echo "ERROR: docker, curl, and jq are required for the image contract check" >&2
  exit 69
fi

if [ "$DOCKER_IMAGE_CONTRACT_REQUIRED" != 0 ] && [ "$DOCKER_IMAGE_CONTRACT_REQUIRED" != 1 ]; then
  echo "ERROR: REQUIRE_OVERLAY must be 0 or 1" >&2
  exit 64
fi

if ! docker image inspect "$DOCKER_IMAGE_CONTRACT_IMAGE" >/dev/null 2>&1; then
  docker pull "$DOCKER_IMAGE_CONTRACT_IMAGE"
fi
docker run --rm --no-healthcheck --name "$DOCKER_IMAGE_CONTRACT_PACKAGE_NAME" \
  --memory=1g --cpus=1 --cpu-shares=256 \
  --entrypoint sh "$DOCKER_IMAGE_CONTRACT_IMAGE" \
  -c 'for c in bash curl tor i2pd tini; do command -v "$c" || exit 1; done'
__cleanup() {
  if docker container inspect "$DOCKER_IMAGE_CONTRACT_NAME" >/dev/null 2>&1; then
    docker rm -f -- "$DOCKER_IMAGE_CONTRACT_NAME" >/dev/null
  fi
}
trap __cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker run -d --no-healthcheck --name "$DOCKER_IMAGE_CONTRACT_NAME" \
  --memory=2g --cpus=2 --cpu-shares=256 \
  -p 127.0.0.1::80 \
  -e LISTEN=0.0.0.0 \
  -e PORT=80 \
  "$DOCKER_IMAGE_CONTRACT_IMAGE" >/dev/null
DOCKER_IMAGE_CONTRACT_PORT="$(docker port "$DOCKER_IMAGE_CONTRACT_NAME" 80/tcp | sed -E 's|.*:||')"
DOCKER_IMAGE_CONTRACT_STATE=""
DOCKER_IMAGE_CONTRACT_DEADLINE=$((SECONDS + DOCKER_IMAGE_CONTRACT_TIMEOUT))
while ((SECONDS < DOCKER_IMAGE_CONTRACT_DEADLINE)); do
  if ! docker inspect -f '{{.State.Running}}' "$DOCKER_IMAGE_CONTRACT_NAME" | grep -qx -- true; then
    docker logs "$DOCKER_IMAGE_CONTRACT_NAME" >&2
    echo "ERROR: image container stopped before health became available" >&2
    exit 1
  fi
  DOCKER_IMAGE_CONTRACT_BODY="$(curl -q -fsS --max-time 3 \
    -H 'Accept: application/json' \
    "http://127.0.0.1:${DOCKER_IMAGE_CONTRACT_PORT}/api/v1/server/healthz" \
    2>/dev/null || true)"
  DOCKER_IMAGE_CONTRACT_STATE="$(printf '%s' "$DOCKER_IMAGE_CONTRACT_BODY" | jq -r '.features.tor.status // empty' 2>/dev/null || true)"
  case "$DOCKER_IMAGE_CONTRACT_STATE" in
    healthy) exit 0 ;;
    error)
      docker logs "$DOCKER_IMAGE_CONTRACT_NAME" >&2
      echo "ERROR: Tor reported an error during image bootstrap" >&2
      exit 1
      ;;
    starting | unavailable | '') sleep 1 ;;
    *)
      docker logs "$DOCKER_IMAGE_CONTRACT_NAME" >&2
      echo "ERROR: unexpected Tor health status: $DOCKER_IMAGE_CONTRACT_STATE" >&2
      exit 1
      ;;
  esac
done

if [ "$DOCKER_IMAGE_CONTRACT_REQUIRED" = 1 ]; then
  docker logs "$DOCKER_IMAGE_CONTRACT_NAME" >&2
  echo "ERROR: Tor did not become healthy within ${DOCKER_IMAGE_CONTRACT_TIMEOUT} seconds" >&2
  exit 1
fi
if docker exec "$DOCKER_IMAGE_CONTRACT_NAME" curl -q -fsS --connect-timeout 5 --max-time 8 https://example.com/ >/dev/null 2>&1; then
  docker logs "$DOCKER_IMAGE_CONTRACT_NAME" >&2
  echo "ERROR: outbound network is available but Tor did not become healthy (status: ${DOCKER_IMAGE_CONTRACT_STATE:-unknown})" >&2
  exit 1
fi
case "$DOCKER_IMAGE_CONTRACT_STATE" in
  starting | unavailable) echo "SKIP: no outbound network" >&2 ;;
  *)
    docker logs "$DOCKER_IMAGE_CONTRACT_NAME" >&2
    echo "ERROR: no valid Tor status from /api/v1/server/healthz" >&2
    exit 1
    ;;
esac
