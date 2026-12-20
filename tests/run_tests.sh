#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612010002-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Monday, November 30, 2026 04:44 EST
# @@File             :  run_tests.sh
# @@Description      :  Run the basic Docker binary-validation tier
# @@Changelog        :  Add explicit dispatch for the separate capacity check
# @@TODO             :  None
# @@Other            :  This is the Docker-only basic test tier
# @@Resource         :  Docker, Alpine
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
set -eo pipefail

SCRIPT_DIR="$SCRIPT_SRC_DIR"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
cd -- "$PROJECT_ROOT"

if [ "${1:-}" = capacity ]; then
  if [ "$#" -ne 1 ]; then
    echo "ERROR: capacity does not accept extra arguments" >&2
    exit 64
  fi
  if ! command -v timeout >/dev/null 2>&1; then
    echo "ERROR: timeout is required for the capacity check" >&2
    exit 69
  fi
  exec timeout --signal=TERM --kill-after=30s "${CASPEED_CAPACITY_RUN_TIMEOUT:-3600}" "$SCRIPT_DIR/performance-capacity.sh"
fi
if [ "$#" -ne 0 ]; then
  echo "Usage: $APPNAME [capacity]" >&2
  exit 64
fi

if command -v docker >/dev/null 2>&1; then
  echo "Docker detected - running the basic tests..."
  exec "$SCRIPT_DIR/docker.sh"
fi

echo "ERROR: docker not found: every test script builds with Docker" >&2
echo "Install Docker: https://docker.com/" >&2
exit 69

# ex: ts=2 sw=2 et filetype=sh
