#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}/casapps/casspeed/runs"
mkdir -p -- "$PROJECT_TMP_ROOT"
PROJECT_TMP_ROOT="$(realpath -e -- "$PROJECT_TMP_ROOT")"
RUN_DIR="$(mktemp -d "$PROJECT_TMP_ROOT/database-compatibility-XXXXXX")"
RUN_DIR="$(realpath -e -- "$RUN_DIR")"
case "$RUN_DIR" in
  "$PROJECT_TMP_ROOT"/*) ;;
  *)
    echo "ERROR: compatibility temp directory is outside project temp" >&2
    exit 73
    ;;
esac
chmod 700 -- "$RUN_DIR"

RUN_ID="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
CONTAINER_PREFIX="casspeed-dbcompat-$RUN_ID"
POSTGRES_NAME="$CONTAINER_PREFIX-postgres"
MYSQL_NAME="$CONTAINER_PREFIX-mysql"
MARIADB_NAME="$CONTAINER_PREFIX-mariadb"
MSSQL_NAME="$CONTAINER_PREFIX-mssql"
LIBSQL_NAME="$CONTAINER_PREFIX-libsql"
MSSQL_PASSWORD="Ab1!$(openssl rand -hex 16)"

cleanup() {
  status=$?
  trap - EXIT
  for container in "$POSTGRES_NAME" "$MYSQL_NAME" "$MARIADB_NAME" "$MSSQL_NAME" "$LIBSQL_NAME"; do
    docker rm -f -- "$container" >/dev/null 2>&1 || true
  done
  rm -r -- "$RUN_DIR"
  exit "$status"
}
trap cleanup EXIT

docker run --detach --name "$POSTGRES_NAME" --label "com.casapps.project=casspeed" \
  --publish 127.0.0.1::5432 --env POSTGRES_HOST_AUTH_METHOD=trust postgres:17-alpine >/dev/null
docker run --detach --name "$MYSQL_NAME" --label "com.casapps.project=casspeed" \
  --publish 127.0.0.1::3306 --env MYSQL_ALLOW_EMPTY_PASSWORD=yes \
  --env MYSQL_DATABASE=casspeed mysql:8.4 >/dev/null
docker run --detach --name "$MARIADB_NAME" --label "com.casapps.project=casspeed" \
  --publish 127.0.0.1::3306 --env MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1 \
  --env MARIADB_DATABASE=casspeed mariadb:11.4 >/dev/null
docker run --detach --name "$MSSQL_NAME" --label "com.casapps.project=casspeed" \
  --publish 127.0.0.1::1433 --env ACCEPT_EULA=Y --env MSSQL_PID=Developer \
  --env "MSSQL_SA_PASSWORD=$MSSQL_PASSWORD" mcr.microsoft.com/mssql/server:2022-latest >/dev/null
docker run --detach --name "$LIBSQL_NAME" --label "com.casapps.project=casspeed" \
  --publish 127.0.0.1::8080 --env SQLD_NODE=primary \
  ghcr.io/tursodatabase/libsql-server:latest >/dev/null

published_port() {
  docker port "$1" "$2/tcp" | awk -F: 'END { print $NF }'
}

CASSPEED_DB_COMPAT_DIR="$RUN_DIR" \
  CASSPEED_DB_POSTGRES_PORT="$(published_port "$POSTGRES_NAME" 5432)" \
  CASSPEED_DB_MYSQL_PORT="$(published_port "$MYSQL_NAME" 3306)" \
  CASSPEED_DB_MARIADB_PORT="$(published_port "$MARIADB_NAME" 3306)" \
  CASSPEED_DB_MSSQL_PORT="$(published_port "$MSSQL_NAME" 1433)" \
  CASSPEED_DB_MSSQL_PASSWORD="$MSSQL_PASSWORD" \
  CASSPEED_DB_LIBSQL_PORT="$(published_port "$LIBSQL_NAME" 8080)" \
  go run ./tests/database_compatibility.go
