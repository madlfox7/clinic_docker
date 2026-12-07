FROM nginxinc/nginx-unprivileged:stable-alpine@sha256:ed04ec1ff34502c339ee5c3ae3f855442398edc1d05591e2b98981dcbbd20b1e

COPY config/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY config/nginx/security_headers.conf config/nginx/html_no_store.conf /etc/nginx/clinic/
COPY config/nginx/locations.conf /etc/nginx/clinic/clinic_locations.conf
COPY config/nginx/errors/clinic-unavailable.html /etc/nginx/clinic/errors/
COPY --chmod=0755 docker/proxy/15-clinic-tls.sh /docker-entrypoint.d/
