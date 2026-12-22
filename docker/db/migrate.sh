#!/bin/sh
set -e
PGPASSFILE="$(mktemp)"
export PGPASSFILE
trap 'rm -f "$PGPASSFILE"' EXIT
chmod 600 "$PGPASSFILE"
printf 'db:5432:*:%s:%s\n' "$POSTGRES_USER" "$(cat /run/secrets/postgres_password)" > "$PGPASSFILE"
psql -X -v ON_ERROR_STOP=1 -h db -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -f /docker-entrypoint-initdb.d/init.sql
psql -X -v ON_ERROR_STOP=1 -h db -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -f /docker-entrypoint-initdb.d/roles.sql
psql -X -v ON_ERROR_STOP=1 -h db -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -f /migrations/rls.sql
[ -s /run/secrets/clinic_api_password ] || { echo 'clinic_api_password missing' >&2; exit 1; }
psql -X -v ON_ERROR_STOP=1 -h db -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -f /migrations/set_api_password.sql
[ -s /run/secrets/audit_db_password ] || { echo 'audit_db_password missing' >&2; exit 1; }
psql -X -v ON_ERROR_STOP=1 -h db -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -f /migrations/set_auditor_password.sql
[ -s /run/secrets/backup_db_password ] || { echo 'backup_db_password missing' >&2; exit 1; }
psql -X -v ON_ERROR_STOP=1 -h db -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -f /migrations/set_backup_password.sql
psql -X -v ON_ERROR_STOP=1 -h db -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -f /migrations/socket_proxy_audit.sql
[ -s /run/secrets/socket_proxy_db_password ] || { echo 'socket_proxy_db_password missing' >&2; exit 1; }
psql -X -v ON_ERROR_STOP=1 -h db -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -f /migrations/set_socket_proxy_password.sql
