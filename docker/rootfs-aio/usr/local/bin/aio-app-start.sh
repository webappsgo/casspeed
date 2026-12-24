#!/bin/bash
set -euo pipefail

PG_BIN=/usr/local/lib/postgresql-bin
attempt=1
while ((attempt <= 60)); do
	if "$PG_BIN/pg_isready" -h /run/postgresql >/dev/null 2>&1 &&
		/usr/bin/valkey-cli -s /run/valkey/valkey.sock ping 2>/dev/null | grep -qx PONG; then
		exec /usr/local/bin/casspeed
	fi
	sleep 1
	attempt=$((attempt + 1))
done

echo 'PostgreSQL and Valkey did not become ready before the application startup deadline.' >&2
exit 1
