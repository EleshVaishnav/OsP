#!/bin/sh
set -eu

# Runs once during initial Postgres volume bootstrap after 001–004 SQL migrations.
# Creates the least-privilege SELECT-only role used by DATABASE_READONLY_URL (I4/I5).
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE ROLE visra_ro LOGIN PASSWORD '${POSTGRES_RO_PASSWORD}';
GRANT USAGE ON SCHEMA public TO visra_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO visra_ro;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM visra_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE visra IN SCHEMA public GRANT SELECT ON TABLES TO visra_ro;
SQL
