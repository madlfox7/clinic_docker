#!/bin/sh
set -eu
pg_user="$(cat /restore/pg_user)"
pg_db="$(cat /restore/pg_db)"

mkdir -p /tmp/pgdata
chmod 700 /tmp/pgdata
tar -xzf /restore/base.tar.gz -C /tmp/pgdata
touch /tmp/pgdata/recovery.signal
cat >> /tmp/pgdata/postgresql.auto.conf <<'CONF'
archive_mode = 'off'
listen_addresses = ''
unix_socket_directories = '/tmp'
restore_command = 'test -f /wal_archive/%f.gz && gzip -dc /wal_archive/%f.gz > %p'
recovery_target_action = 'promote'
CONF
pg_ctl -D /tmp/pgdata -l /tmp/pg.log -w -t 60 start >/dev/null
trap 'pg_ctl -D /tmp/pgdata -m fast stop >/dev/null 2>&1 || true' EXIT

i=0
in_rec=t
while [ "$i" -lt 60 ]; do
  in_rec="$(psql -X -h /tmp -U "$pg_user" -d "$pg_db" -At -c "SELECT pg_is_in_recovery();" 2>/dev/null || echo t)"
  [ "$in_rec" = "f" ] && break
  i=$(( i + 1 ))
  sleep 1
done
[ "$in_rec" = "f" ] || { echo "recovery did not complete in time" >&2; cat /tmp/pg.log >&2; exit 1; }

for t in users doctors appointments visit_notes prescriptions audit_events; do
  n="$(psql -X -v ON_ERROR_STOP=1 -h /tmp -U "$pg_user" -d "$pg_db" -At -c "SELECT count(*) FROM $t;")"
  echo "COUNT|$t|$n"
done
for t in visit_notes prescriptions; do
  psql -X -v ON_ERROR_STOP=1 -h /tmp -U "$pg_user" -d "$pg_db" -At -c \
    "SELECT 'ENC|$t|' || count(*) || '|' || count(*) FILTER (WHERE body LIKE 'fe2:%') FROM $t;"
done
