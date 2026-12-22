FROM postgres:16.15@sha256:1a6ab3f5345eb6dbe04a1349529caabdb0ab09293a09590fad07b2246bfa4b54

RUN mkdir -p /wal_archive && chown 999:999 /wal_archive && chmod 750 /wal_archive
COPY --chmod=0644 docker/db/pg_hba.conf /etc/postgresql/pg_hba.conf
COPY db/init.sql /docker-entrypoint-initdb.d/init.sql
COPY db/roles.sql /docker-entrypoint-initdb.d/roles.sql
COPY db/set_api_password.sql /migrations/set_api_password.sql
COPY db/rls.sql /migrations/rls.sql
COPY db/rls/ /migrations/rls/
COPY db/set_auditor_password.sql /migrations/set_auditor_password.sql
COPY db/set_backup_password.sql /migrations/set_backup_password.sql
COPY db/socket_proxy_audit.sql /migrations/socket_proxy_audit.sql
COPY db/set_socket_proxy_password.sql /migrations/set_socket_proxy_password.sql
COPY --chmod=0755 docker/db/migrate.sh /migrations/migrate.sh
