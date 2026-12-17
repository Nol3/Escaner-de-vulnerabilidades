FROM debian:bookworm-slim AS engine-builder

RUN apt-get update && apt-get install -y gcc make && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY engine/src ./src
COPY engine/Makefile .
RUN make


FROM python:3.12-slim

RUN apt-get update && apt-get install -y \
    libcairo2 libpango-1.0-0 libpangocairo-1.0-0 \
    libgdk-pixbuf-2.0-0 libffi-dev shared-mime-info libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

COPY --from=engine-builder /build/vuln-scanner /usr/local/bin/vuln-scanner
# The worker runs as non-root appuser; Docker cap_add does not grant effective
# capabilities to a non-root UID, so the binary carries CAP_NET_RAW itself.
RUN setcap cap_net_raw+ep /usr/local/bin/vuln-scanner

RUN pip install uv

WORKDIR /app
COPY backend/pyproject.toml ./
COPY backend/uv.lock ./
RUN uv sync --no-dev --frozen

COPY backend/app/ ./app/
COPY backend/alembic/ ./alembic/
COPY backend/alembic.ini .

RUN groupadd -r appuser && useradd -r -g appuser -d /home/appuser appuser \
    && mkdir -p /home/appuser /tmp/scans \
    && chown -R appuser:appuser /app /home/appuser /tmp/scans
USER appuser

CMD ["uv", "run", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
