FROM postgres:16.15@sha256:1a6ab3f5345eb6dbe04a1349529caabdb0ab09293a09590fad07b2246bfa4b54

RUN mkdir -p /backups /wal_archive && chown 999:999 /backups /wal_archive && chmod 750 /backups /wal_archive
COPY --chmod=0755 docker/backup/crypto.sh /usr/local/bin/crypto.sh
COPY --chmod=0755 docker/backup/backup.sh /usr/local/bin/backup.sh

USER 999:999
ENTRYPOINT ["/usr/local/bin/backup.sh"]
