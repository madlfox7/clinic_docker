# Stage 1 (builder): install the dependencies into a virtualenv in /opt/venv.
FROM python:3.12.14-slim-trixie@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f AS builder

COPY docker/audit_anchor/requirements.txt .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt \
    && /opt/venv/bin/python -m pip uninstall -y pip \
    && rm -rf /opt/venv/lib/python3.12/site-packages/pip* \
    && find /opt/venv -type d -name __pycache__ -prune -exec rm -rf {} +

# Stage 2 (runtime): copy only the ready virtualenv; pip is not needed to run the anchor.
FROM python:3.12.14-slim-trixie@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f

WORKDIR /audit

RUN useradd --system --uid 10002 auditor

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1

# Remove pip from the system Python, so the runtime image has no pip at all.
RUN rm -rf /usr/local/bin/pip* \
    /usr/local/lib/python*/site-packages/pip* \
    /usr/local/lib/python*/ensurepip

COPY audit/canon.py audit/chainlib.py audit/anchor.py audit/verify_audit.py ./

RUN mkdir /status && chown 10002:10002 /status && chmod 755 /status
RUN mkdir /anchors && chown 10002:10002 /anchors && chmod 700 /anchors

USER 10002
CMD ["python", "anchor.py"]
