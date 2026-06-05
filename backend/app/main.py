from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import asyncio
import time

import structlog
from fastapi import Depends, FastAPI, Request, Response, WebSocket, WebSocketDisconnect, status
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy import text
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
        await repo.create(
            username=settings.admin_username,
            password_hash=settings.admin_password_hash,
            role=UserRole.ADMIN,
        )
        log.info("bootstrap_admin_created", username=settings.admin_username)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    configure_logging()
    if settings.admin_password and not settings.admin_password_hash:
        raise ValueError(
            "ADMIN_PASSWORD set in env but ADMIN_PASSWORD_HASH not found. "
            "Generate hash: python -m app.cli hash_password <password>"
        )
    await _bootstrap_admin()
    yield


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_v1, prefix="/api")


@app.middleware("http")
async def trace_middleware(request: Request, call_next: object) -> Response:
    trace_id = request.headers.get("X-Request-ID", str(uuid.uuid4())[:8])
    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(
        trace_id=trace_id,
        method=request.method,
        path=request.url.path,
    )
    start = time.perf_counter()
    response: Response = await call_next(request)  # type: ignore[operator]
    duration = time.perf_counter() - start
    http_request_duration.labels(
        method=request.method,
        path=request.url.path,
        status_code=response.status_code,
    ).observe(duration)
    response.headers["X-Request-ID"] = trace_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if not settings.debug:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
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
            pong = await r.ping()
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


@app.websocket("/ws/scans/{scan_id}")
async def scan_websocket(websocket: WebSocket, scan_id: int) -> None:
    """Live scan status updates. Sends {event, scan_id, status} on every state change.
    Closes automatically when scan reaches DONE or FAILED."""
    from app.db.models.scan import ScanStatus
    from app.db.session import get_db as _get_db
    from app.repositories.scan_repo import ScanRepository

    await websocket.accept()
    last_status = None

    try:
        async for db in _get_db():
            repo = ScanRepository(db)
            while True:
                scan = await repo.get_by_id(scan_id)
                if scan is None:
                    await websocket.send_json({"event": "not_found", "scan_id": scan_id})
                    await websocket.close(code=1008)
                    return

                if scan.status != last_status:
                    last_status = scan.status
                    await websocket.send_json({
                        "event": "status_changed",
                        "scan_id": scan_id,
                        "status": scan.status.value,
                    })

                if scan.status in (ScanStatus.DONE, ScanStatus.FAILED):
                    await websocket.send_json({"event": "completed", "scan_id": scan_id})
                    await websocket.close()
                    return

                await asyncio.sleep(2)
    except WebSocketDisconnect:
        log.info("ws_disconnected", scan_id=scan_id)
