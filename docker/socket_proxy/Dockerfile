FROM python:3.12.14-slim-trixie@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f

ENV PYTHONDONTWRITEBYTECODE=1

RUN groupadd -g 999 proxyclients \
    && mkdir -p /run/proxy && chown 0:999 /run/proxy && chmod 750 /run/proxy

COPY --chmod=0755 docker/socket_proxy/proxy.py /usr/local/bin/proxy.py
COPY --chmod=0644 docker/socket_proxy/allowlist.json /etc/socket_proxy/allowlist.json
RUN chmod 755 /etc/socket_proxy && chmod 644 /etc/socket_proxy/allowlist.json

CMD ["python", "/usr/local/bin/proxy.py"]
