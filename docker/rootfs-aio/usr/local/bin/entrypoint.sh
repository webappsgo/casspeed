#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
##@Version           :  202612062354-git
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
# @@License          :  WTFPL
# @@ReadME           :  docs/deployment.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Sunday, December 06, 2026 22:08 EST
# @@File             :  entrypoint.sh
# @@Description      :  Initialize bundled PostgreSQL and start the AIO services.
# @@Changelog        :  Add version metadata and simplify secret-file loading.
# @@TODO             :  None
# @@Other            :  AIO container startup entrypoint.
# @@Resource         :  None
# @@Terminal App     :  no
# @@sudo/root        :  yes
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2034
VERSION="202612062354-git"
set -eo pipefail

export TZ="${TZ:-America/New_York}"
ln -snf "/usr/share/zoneinfo/${TZ}" /etc/localtime
printf '%s\n' "$TZ" > /etc/timezone

DB_NAME="${DB_NAME:-casspeed}"
DB_USER="${DB_USER:-casspeed}"
if [[ ! "$DB_NAME" =~ ^[A-Za-z_][A-Za-z0-9_]*$ || ! "$DB_USER" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
	echo 'DB_NAME and DB_USER must be valid PostgreSQL identifiers.' >&2
	exit 1
fi
export DB_NAME DB_USER

mkdir -p /data/db/postgres /data/db/valkey /data/log/postgres /data/log/valkey /run/postgresql /run/valkey
install -d -o casspeed -g casspeed -m 0750 /config/casspeed /data/casspeed
install -d -o casspeed -g casspeed -m 0750 /data/db/sqlite
install -d -o casspeed -g casspeed -m 0750 /data/backups/casspeed
install -d -o casspeed -g casspeed -m 0750 /data/log/casspeed
chown -R postgres:postgres /data/db/postgres /data/log/postgres /run/postgresql
chown -R valkey:valkey /data/db/valkey /data/log/valkey
# The AIO build reserves the highest available service account ID for casspeed.
chown valkey:casspeed /run/valkey
chmod 0700 /data/db/postgres
chmod 0755 /run/postgresql
chmod 2770 /run/valkey

PG_BIN=/usr/local/lib/postgresql-bin
if [[ ! -f "$PGDATA/PG_VERSION" ]]; then
	install -d -o postgres -g postgres -m 0700 "$PGDATA"
	install -d -o postgres -g postgres -m 0750 /data/log/postgres
	su -s /bin/bash postgres -c "$PG_BIN/initdb --auth-local=trust -D '$PGDATA'"
	cp /usr/share/casspeed/postgres/postgresql.conf "$PGDATA/postgresql.conf"
	chown postgres:postgres "$PGDATA/postgresql.conf"
	su -s /bin/bash postgres -c "$PG_BIN/pg_ctl -D '$PGDATA' -l /data/log/postgres/init.log start"
	attempt=1
	while [[ "${attempt}" -le 60 ]]; do
		if su -s /bin/bash postgres -c "$PG_BIN/pg_isready -h /run/postgresql" >/dev/null 2>&1; then break; fi
		sleep 1
		attempt=$((attempt + 1))
	done
	if ! su -s /bin/bash postgres -c "$PG_BIN/pg_isready -h /run/postgresql" >/dev/null 2>&1; then
		echo 'PostgreSQL did not become ready during initialization.' >&2
		exit 1
	fi
	DB_PASSWORD="${DB_PASSWORD:-$(openssl rand -hex 24)}"
	(umask 077; printf '%s' "$DB_PASSWORD" > "$PGDATA/app-password")
	export DB_PASSWORD
	su -s /bin/bash postgres -c "$PG_BIN/psql -v ON_ERROR_STOP=1 postgres" <<'SQL'
\getenv sql_db_name DB_NAME
\getenv sql_db_user DB_USER
\getenv sql_db_password DB_PASSWORD
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'sql_db_user', :'sql_db_password') \gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'sql_db_name', :'sql_db_user') \gexec
SQL
	sed -i 's/^local[[:space:]]\+all[[:space:]]\+all[[:space:]]\+.*/local   all   all   scram-sha-256/' "$PGDATA/pg_hba.conf"
	su -s /bin/bash postgres -c "$PG_BIN/pg_ctl -D '$PGDATA' stop"
fi

if [[ ! -f "$PGDATA/app-password" ]]; then
	echo 'PostgreSQL credential file is missing; refusing to start.' >&2
	exit 1
fi
chmod 0600 "$PGDATA/app-password"
DB_PASSWORD="$(< "$PGDATA/app-password")"
export DB_TYPE=postgres DB_HOST=unix:///run/postgresql DB_NAME DB_USER DB_PASSWORD

/usr/bin/supervisord -c /etc/supervisor/supervisord.conf &
supervisor_pid=$!
trap 'kill -TERM "$supervisor_pid" 2>/dev/null || true' RTMIN+3 TERM INT
set +e
wait "$supervisor_pid"
status=$?
if kill -0 "$supervisor_pid" 2>/dev/null; then
	wait "$supervisor_pid"
	status=$?
fi
exit "$status"
