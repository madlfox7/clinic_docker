#!/bin/sh
set -eu
umask 077

PGHOST="${PGHOST:-db}"
PGPORT="${PGPORT:-5432}"
PGDATABASE="${PGDATABASE:-clinic}"
PGUSER="${PGUSER:-clinic_backup}"
BACKUP_DIR="${BACKUP_DIR:-/backups}"
WAL_ARCHIVE_DIR="${WAL_ARCHIVE_DIR:-/wal_archive}"
BACKUP_INTERVAL_SECONDS="${BACKUP_INTERVAL_SECONDS:-3600}"
BACKUP_KEEP_COUNT="${BACKUP_KEEP_COUNT:-5}"
KEY_FILE="${BACKUP_ENCRYPTION_KEY_FILE:-/run/secrets/backup_encryption_key}"
PASS_FILE="${BACKUP_DB_PASSWORD_FILE:-/run/secrets/backup_db_password}"
HEALTH_FILE="/tmp/backup_healthy"

if [ "${1:-}" = "--health" ]; then
  [ -f "$HEALTH_FILE" ] || exit 1
  last="$(cat "$HEALTH_FILE")"
  now="$(date +%s)"
  max_age=$(( BACKUP_INTERVAL_SECONDS + 300 ))
  [ $(( now - last )) -lt "$max_age" ] || exit 1
  exit 0
fi

PGPASSFILE="$(mktemp /tmp/pgpass.XXXXXX)"
export PGPASSFILE
WORK_DIR=""
SLEEP_PID=""

cleanup() {
  [ -n "$SLEEP_PID" ] && kill "$SLEEP_PID" 2>/dev/null || true
  rm -f "$PGPASSFILE"
  [ -n "$WORK_DIR" ] && rm -rf "$WORK_DIR" || true
}
trap cleanup EXIT

init_pgpass() {
  [ -r "$PASS_FILE" ] && [ -s "$PASS_FILE" ] || {
    echo "backup_db_password missing or unreadable" >&2
    exit 1
  }
  [ -r "$KEY_FILE" ] && [ -s "$KEY_FILE" ] || {
    echo "backup_encryption_key missing or unreadable" >&2
    exit 1
  }
  chmod 600 "$PGPASSFILE"
  printf '%s:%s:*:%s:%s\n' "$PGHOST" "$PGPORT" "$PGUSER" "$(tr -d '\r\n' < "$PASS_FILE")" > "$PGPASSFILE"
}

wait_for_db() {
  i=0
  while [ "$i" -lt 30 ]; do
    if psql -X -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" -c 'SELECT 1' >/dev/null 2>&1; then
      return 0
    fi
    i=$(( i + 1 ))
    sleep 2
  done
  echo "database not reachable as $PGUSER" >&2
  return 1
}

prune_prefix() {
  prefix="$1"
  suffix="$2"
  count=0
  for f in $(ls -1r "$BACKUP_DIR/${prefix}"*"${suffix}" 2>/dev/null || true); do
    count=$(( count + 1 ))
    if [ "$count" -gt "$BACKUP_KEEP_COUNT" ]; then
      rm -f "$f" "${f}.hmac"
    fi
  done
}

prune_old() {
  prune_prefix "base_" ".tar.gz.enc"
  prune_prefix "dump_" ".dump.enc"

  oldest_base="$(ls -1 "$BACKUP_DIR"/base_*.tar.gz.enc 2>/dev/null | sort | head -n 1 || true)"
  if [ -n "$oldest_base" ]; then
    cutoff=$(( $(stat -c %Y "$oldest_base") - 300 ))
    for wal in "$WAL_ARCHIVE_DIR"/*.gz; do
      [ -f "$wal" ] || continue
      wal_mtime="$(stat -c %Y "$wal")"
      if [ "$wal_mtime" -lt "$cutoff" ]; then
        rm -f "$wal"
      fi
    done
  fi
}

run_once() {
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  while [ -e "$BACKUP_DIR/base_${ts}.tar.gz.enc" ]; do
    sleep 1
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
  done

  WORK_DIR="$(mktemp -d /tmp/backup.XXXXXX)"

  pg_basebackup -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" \
    -D "$WORK_DIR/base" -Ft -z -X fetch --checkpoint=fast
  /usr/local/bin/crypto.sh encrypt "$KEY_FILE" \
    "$WORK_DIR/base/base.tar.gz" \
    "$BACKUP_DIR/base_${ts}.tar.gz.enc" \
    "$BACKUP_DIR/base_${ts}.tar.gz.enc.hmac"
  rm -rf "$WORK_DIR/base"

  pg_dump -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" \
    -Fc -f "$WORK_DIR/dump.dump"
  /usr/local/bin/crypto.sh encrypt "$KEY_FILE" \
    "$WORK_DIR/dump.dump" \
    "$BACKUP_DIR/dump_${ts}.dump.enc" \
    "$BACKUP_DIR/dump_${ts}.dump.enc.hmac"
  rm -rf "$WORK_DIR"
  WORK_DIR=""

  prune_old
  date +%s > "$HEALTH_FILE"
  echo "backup ok: $ts"
}

init_pgpass
wait_for_db

if [ "${1:-}" = "--once" ]; then
  run_once
  exit 0
fi

trap 'cleanup; exit 0' TERM INT

while true; do
  run_once
  sleep "$BACKUP_INTERVAL_SECONDS" &
  SLEEP_PID=$!
  wait "$SLEEP_PID" || true
  SLEEP_PID=""
done
