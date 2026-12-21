#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 -U postgres -d rastro --set=secret="$RASTRO_DB_PASSWORD" <<'SQL'
CREATE ROLE rastro_app LOGIN PASSWORD :'secret';
REVOKE ALL ON DATABASE rastro FROM PUBLIC;
GRANT CONNECT ON DATABASE rastro TO rastro_app;
GRANT USAGE,CREATE ON SCHEMA public TO rastro_app;
SQL
