from __future__ import annotations

import time
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import cast

import structlog
from fastapi import Depends, FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1 import router as api_v1
from app.core.config import settings
from app.core.limiter import limiter
from app.core.logging import configure_logging
from app.core.metrics import http_request_duration
from app.db.session import get_db

log = structlog.get_logger(__name__)


async def _bootstrap_admin() -> None:
    from app.db.models.scan import UserRole
    from app.db.session import AsyncSessionLocal
    from app.repositories.user_repo import UserRepository

    if not settings.admin_password_hash:
        return
    async with AsyncSessionLocal() as db:
        repo = UserRepository(db)
        if await repo.count() > 0:
            return
        try:
            await repo.create(
                username=settings.admin_username,
                password_hash=settings.admin_password_hash,
                role=UserRole.ADMIN,
            )
            log.info("bootstrap_admin_created", username=settings.admin_username)
        except IntegrityError:
            # Two uvicorn workers may race on first boot; the unique username
            # constraint makes one of them lose harmlessly.
            await db.rollback()
            log.info("bootstrap_admin_already_created", username=settings.admin_username)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    configure_logging()
    if settings.admin_password and not settings.admin_password_hash:
        raise ValueError(
            "ADMIN_PASSWORD set in env but ADMIN_PASSWORD_HASH not found. "
            "Generate a hash: python -m app.cli.hash_password <password>"
        )
    await _bootstrap_admin()
    yield


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_v1, prefix="/api")

_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


@app.middleware("http")
async def trace_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    trace_id = request.headers.get("X-Request-ID", str(uuid.uuid4())[:8])
    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(
        trace_id=trace_id,
        method=request.method,
        path=request.url.path,
    )
    start = time.perf_counter()
    response = await call_next(request)
    duration = time.perf_counter() - start

    # Label by route template (e.g. /api/v1/scans/{scan_id}) instead of the
    # raw path to avoid unbounded Prometheus cardinality.
    route = request.scope.get("route")
    path_label = getattr(route, "path", request.url.path)
    http_request_duration.labels(
        method=request.method,
        path=path_label,
        status_code=response.status_code,
    ).observe(duration)

    response.headers["X-Request-ID"] = trace_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    if not request.url.path.startswith(_DOCS_PATHS):
        response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if not settings.debug:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
    return response


@app.get("/health")
async def health() -> dict[str, str]:
    """Alias for /health/live — backward compatible."""
    return {"status": "ok"}


@app.get("/health/live")
async def health_live() -> dict[str, str]:
    """Liveness probe — process is running. No I/O."""
    return {"status": "ok"}


@app.get("/health/ready")
async def health_ready(
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    """Readiness probe — checks DB and Redis connectivity."""
    checks: dict[str, object] = {"db": "ok", "redis": "ok"}
    ready = True

    try:
        await db.execute(text("SELECT 1"))
    except Exception as exc:
        log.warning("db_readiness_failed", error=str(exc))
        checks["db"] = f"error: {type(exc).__name__}"
        ready = False

    try:
        from redis.asyncio import Redis

        r = Redis.from_url(settings.redis_url, decode_responses=True)
        try:
            pong = await cast(Awaitable[bool], r.ping())
            if not pong:
                raise RuntimeError("ping returned false")
        finally:
            await r.aclose()
    except Exception as exc:
        log.warning("redis_readiness_failed", error=str(exc))
        checks["redis"] = f"error: {type(exc).__name__}"
        ready = False

    checks["status"] = "ok" if ready else "degraded"
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return checks


@app.get("/metrics", include_in_schema=False)
async def metrics() -> Response:
    """Prometheus scrape endpoint."""
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
