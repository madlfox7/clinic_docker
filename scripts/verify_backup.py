#!/usr/bin/env python3
import json
import os
import shlex
import subprocess
import sys
import time

TABLES = ("users", "doctors", "appointments", "visit_notes", "prescriptions", "audit_events")
ENCRYPTED_TABLES = ("visit_notes", "prescriptions")

COMPOSE_TEXT = os.environ.get("COMPOSE", "docker compose")
COMPOSE = shlex.split(COMPOSE_TEXT)


def docker_prefix(words):
    if "compose" not in words:
        return []
    return words[:words.index("compose")]


DOCKER = docker_prefix(COMPOSE)


def fail(msg):
    print(f"ERROR: {msg}", file=sys.stderr, flush=True)
    sys.exit(1)


def compose_config():
    res = subprocess.run(COMPOSE + ["config", "--format", "json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0:
        fail(f"compose config failed: {res.stderr.strip()}")
    return json.loads(res.stdout)


def wal_archive_state():
    script = """
set -eu
wal_count=0
latest_wal_ts=0
for w in /wal_archive/*.gz; do
  [ -f "$w" ] || continue
  wal_count=$(( wal_count + 1 ))
  ts="$(stat -c %Y "$w")"
  [ "$ts" -gt "$latest_wal_ts" ] && latest_wal_ts="$ts"
done
printf 'WAL_COUNT=%s\nWAL_LATEST_TS=%s\nNOW_TS=%s\n' "$wal_count" "$latest_wal_ts" "$(date +%s)"
"""
    res = subprocess.run(COMPOSE + ["exec", "-T", "backup", "sh", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0:
        fail(f"failed to read WAL archive state: {res.stderr.strip()}")
    meta = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k] = v.strip()
    return meta


def switch_wal(pg_user, pg_db):
    sql = ("WITH b AS (SELECT pg_current_wal_lsn() AS lsn), s AS (SELECT pg_switch_wal() FROM b) "
           "SELECT b.lsn || '|' || pg_current_wal_lsn() || '|' || pg_walfile_name(pg_current_wal_lsn() - 1) "
           "FROM b, s;")
    res = subprocess.run(
        COMPOSE + ["exec", "-T", "db", "psql", "-X", "-v", "ON_ERROR_STOP=1", "-U", pg_user, "-d", pg_db, "-At", "-c", sql],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if res.returncode != 0:
        fail(f"pg_switch_wal failed: {res.stderr.strip()}")
    before, after, closed = res.stdout.strip().split("|")
    if before == after:
        return None
    for _ in range(20):
        check = subprocess.run(
            COMPOSE + ["exec", "-T", "backup", "test", "-f", f"/wal_archive/{closed}.gz"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if check.returncode == 0:
            return closed
        time.sleep(0.5)
    fail(f"WAL segment {closed} was not archived within 10s")


def query_live_state():
    sql_block = "\n".join(f"SELECT '{t}', count(*) FROM {t};" for t in TABLES)
    script = f"""
set -eu
PGPASSFILE="$(mktemp /tmp/vpg.XXXXXX)"
export PGPASSFILE
trap 'rm -f "$PGPASSFILE"' EXIT
chmod 600 "$PGPASSFILE"
printf '%s:5432:*:%s:%s\\n' "${{PGHOST:-db}}" "${{PGUSER:-clinic_backup}}" "$(tr -d '\\r\\n' < /run/secrets/backup_db_password)" > "$PGPASSFILE"
latest_base="$(ls -1 /backups/base_*.tar.gz.enc 2>/dev/null | sort | tail -n 1 || true)"
printf 'BASE=%s\\n' "$latest_base"
psql -X -v ON_ERROR_STOP=1 -h "${{PGHOST:-db}}" -U "${{PGUSER:-clinic_backup}}" -d "${{PGDATABASE:-clinic}}" -At -F "|" <<'SQL'
{sql_block}
SQL
"""
    res = subprocess.run(COMPOSE + ["exec", "-T", "backup", "sh", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0:
        fail(f"failed to query live DB / backup state: {res.stderr.strip()}")
    meta = {}
    counts = {}
    for line in res.stdout.splitlines():
        if "=" in line and "|" not in line:
            k, v = line.split("=", 1)
            meta[k] = v.strip()
        elif "|" in line:
            t, c = line.split("|", 1)
            counts[t.strip()] = int(c.strip())
    return meta, counts


def run_restore_via_proxy(base_path, wal_volume, staging_volume, pg_user, pg_db):
    script = """
set -eu
staging=/restore_staging
cleanup() { rm -rf "$staging"/base.tar.gz "$staging"/restore.sh "$staging"/pg_user "$staging"/pg_db; }
trap cleanup EXIT
cleanup
/usr/local/bin/crypto.sh decrypt /run/secrets/backup_encryption_key "$1" "${1}.hmac" "$staging/base.tar.gz"
cp /usr/local/bin/restore.sh "$staging/restore.sh"
printf '%s' "$4" > "$staging/pg_user"
printf '%s' "$5" > "$staging/pg_db"
chmod 644 "$staging/base.tar.gz" "$staging/restore.sh" "$staging/pg_user" "$staging/pg_db"
/opt/python/bin/python3 /usr/local/bin/restore_client.py "$2" "$3"
"""
    res = subprocess.run(
        COMPOSE + ["exec", "-T", "backup", "sh", "-c", script, "--",
                   base_path, wal_volume, staging_volume, pg_user, pg_db],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if res.returncode != 0:
        fail(f"restore verification failed: {res.stderr.decode(errors='replace').strip()}")
    restored_counts = {}
    enc_stats = {}
    for line in res.stdout.decode(errors="replace").splitlines():
        parts = line.strip().split("|")
        if len(parts) == 3 and parts[0] == "COUNT":
            restored_counts[parts[1]] = int(parts[2])
        elif len(parts) == 4 and parts[0] == "ENC":
            enc_stats[parts[1]] = (int(parts[2]), int(parts[3]))
    return restored_counts, enc_stats


def main():
    if not DOCKER:
        fail(f"cannot derive docker command from COMPOSE={COMPOSE_TEXT!r}")
    cfg = compose_config()
    project = cfg.get("name") or ""
    volumes = cfg.get("volumes") or {}
    wal_vol = (volumes.get("wal_archive") or {}).get("name") or f"{project}_wal_archive"
    staging_vol = (volumes.get("restore_staging") or {}).get("name") or f"{project}_restore_staging"
    db_env = ((cfg.get("services") or {}).get("db") or {}).get("environment") or {}
    pg_user = db_env.get("POSTGRES_USER") or "clinic"
    pg_db = db_env.get("POSTGRES_DB") or "clinic"

    t0 = time.monotonic()
    wal_meta = wal_archive_state()
    switched = switch_wal(pg_user, pg_db)
    meta, live_counts = query_live_state()
    base_path = meta.get("BASE", "")
    if not base_path:
        fail("no encrypted base backup found in /backups (run make backup first)")

    restored_counts, enc_stats = run_restore_via_proxy(base_path, wal_vol, staging_vol, pg_user, pg_db)
    rto = time.monotonic() - t0

    print(f"Backup verified: {os.path.basename(base_path)}")
    print("HMAC-SHA256:     OK (verified before decryption)")
    if switched:
        print(f"WAL switch:      archived segment {switched}")
    else:
        print("WAL switch:      not needed (no new WAL since the last switch)")
    print("Table counts (live vs restored):")
    mismatches = []
    for t in TABLES:
        live_n = live_counts.get(t, -1)
        rest_n = restored_counts.get(t, -1)
        status = "OK" if live_n == rest_n else "MISMATCH"
        if live_n != rest_n:
            mismatches.append(t)
        print(f"  {t:<16} live={live_n:<6} restored={rest_n:<6} {status}")

    enc_ok = True
    print("Field encryption check (restored DB):")
    for t in ENCRYPTED_TABLES:
        total, encrypted = enc_stats.get(t, (0, 0))
        ok = total == encrypted
        if not ok:
            enc_ok = False
        print(f"  {t:<16} {encrypted}/{total} encrypted (fe2:) {'OK' if ok else 'PLAINTEXT FOUND'}")

    wal_count = int(wal_meta.get("WAL_COUNT", "0"))
    wal_latest = int(wal_meta.get("WAL_LATEST_TS", "0"))
    now_ts = int(wal_meta.get("NOW_TS", "0"))
    wal_age = max(0, now_ts - wal_latest) if wal_latest > 0 else None
    wal_age_str = f"{wal_age}s" if wal_age is not None else "n/a"
    print(f"WAL archive:     {wal_count} segment(s), latest archived {wal_age_str} before this check")
    print("RPO target:      archive_timeout=60s (max data loss window while the database is active)")
    print(f"RPO measured:    latest archived WAL segment was {wal_age_str} old before this check")
    print(f"RTO:             {rto:.2f}s")

    if mismatches:
        fail(f"row count mismatch in: {', '.join(mismatches)}")
    if not enc_ok:
        fail("unencrypted medical record found in restored DB")
    print("RESULT:          PASS")


if __name__ == "__main__":
    main()
