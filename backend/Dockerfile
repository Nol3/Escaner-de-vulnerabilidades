FROM debian:bookworm-slim AS engine-builder

RUN apt-get update && apt-get install -y gcc make && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY engine/src ./src
COPY engine/Makefile .
RUN make


FROM python:3.12-slim

RUN apt-get update && apt-get install -y \
    libcairo2 libpango-1.0-0 libpangocairo-1.0-0 \
    libgdk-pixbuf2.0-0 libffi-dev shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

COPY --from=engine-builder /build/vuln-scanner /usr/local/bin/vuln-scanner

RUN pip install uv

WORKDIR /app
COPY backend/pyproject.toml ./
COPY backend/uv.lock ./
RUN uv sync --no-dev --frozen

COPY backend/app/ ./app/
COPY backend/alembic/ ./alembic/
COPY backend/alembic.ini .

RUN groupadd -r appuser && useradd -r -g appuser appuser \
    && chown -R appuser:appuser /app \
    && mkdir -p /tmp/scans && chown appuser:appuser /tmp/scans
USER appuser

CMD ["uv", "run", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
