FROM python:3.12.14-slim-trixie@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f AS python

FROM postgres:16.15@sha256:1a6ab3f5345eb6dbe04a1349529caabdb0ab09293a09590fad07b2246bfa4b54

COPY --from=python /usr/local/bin/python3.12 /opt/python/bin/python3.12
COPY --from=python /usr/local/lib/libpython3.12.so.1.0 /opt/python/lib/libpython3.12.so.1.0
COPY --from=python /usr/local/lib/python3.12 /opt/python/lib/python3.12
RUN rm -rf /opt/python/lib/python3.12/test /opt/python/lib/python3.12/idlelib \
      /opt/python/lib/python3.12/tkinter /opt/python/lib/python3.12/turtledemo \
      /opt/python/lib/python3.12/ensurepip /opt/python/lib/python3.12/lib-dynload/_tkinter*.so \
      2>/dev/null; \
    find /opt/python -name '__pycache__' -prune -exec rm -rf {} + ; \
    ln -s python3.12 /opt/python/bin/python3
ENV PYTHONDONTWRITEBYTECODE=1

RUN mkdir -p /backups /wal_archive /restore_staging \
    && chown 999:999 /backups /wal_archive /restore_staging \
    && chmod 750 /backups /wal_archive /restore_staging
COPY --chmod=0755 docker/backup/crypto.sh /usr/local/bin/crypto.sh
COPY --chmod=0755 docker/backup/backup.sh /usr/local/bin/backup.sh
COPY --chmod=0755 docker/backup/restore.sh /usr/local/bin/restore.sh
COPY --chmod=0755 docker/backup/restore_client.py /usr/local/bin/restore_client.py

USER 999:999
ENTRYPOINT ["/usr/local/bin/backup.sh"]
