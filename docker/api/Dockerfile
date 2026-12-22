# Stage 1 (builder): install the dependencies into a virtualenv in /opt/venv.
FROM python:3.12.14-slim-trixie@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f AS builder

COPY app/requirements.txt .
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt \
    && /opt/venv/bin/python -m pip uninstall -y pip \
    && rm -rf /opt/venv/lib/python3.12/site-packages/pip* \
    && find /opt/venv -type d -name __pycache__ -prune -exec rm -rf {} +

# Stage 2 (runtime): copy only the ready virtualenv; pip is not needed to run the app.
FROM python:3.12.14-slim-trixie@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f

WORKDIR /app

RUN useradd --system --uid 10001 app

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1

# Remove pip from the system Python, so the runtime image has no pip at all.
RUN rm -rf /usr/local/bin/pip* \
    /usr/local/lib/python*/site-packages/pip* \
    /usr/local/lib/python*/ensurepip

COPY app/ .

EXPOSE 8000
USER app
CMD ["sh", "-c", "python -m cli.migrate_medical_fields && exec uvicorn main:app --host 0.0.0.0 --port 8000 --no-proxy-headers"]
