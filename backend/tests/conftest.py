from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy import make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

if TYPE_CHECKING:
    from testcontainers.postgres import PostgresContainer

_PG_KEY: pytest.StashKey["PostgresContainer"] = pytest.StashKey()
_ENGINE_KEY: pytest.StashKey[AsyncEngine] = pytest.StashKey()
_SESSION_FACTORY_KEY: pytest.StashKey[async_sessionmaker[AsyncSession]] = pytest.StashKey()

_TEST_ADMIN_PASSWORD = "test-password-abc-123"


def pytest_sessionstart(session: pytest.Session) -> None:
    """Spin up a Postgres testcontainer and run Alembic migrations against it.

    Runs before any test imports so DATABASE_URL is set before `app.main` loads.
    Skipped during `--collect-only` to avoid needless Docker work.
    """
    if session.config.option.collectonly or os.environ.get("NO_DOCKER"):
        return

    from testcontainers.postgres import PostgresContainer

    try:
        pg = PostgresContainer("postgres:16-alpine")
        pg.start()
    except Exception as exc:
        raise RuntimeError(
            "Failed to start PostgreSQL testcontainer. "
            "Ensure Docker Desktop is running before invoking pytest."
        ) from exc

    database_url = make_url(pg.get_connection_url()).set(
        drivername="postgresql+asyncpg"
    )
    database_url_str = database_url.render_as_string(hide_password=False)
    os.environ["DATABASE_URL"] = database_url_str
    os.environ.setdefault("SECRET_KEY", "test-secret-key-at-least-32-chars-long-xxx")

    from passlib.context import CryptContext
    _pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
    os.environ["ADMIN_PASSWORD_HASH"] = _pwd_ctx.hash(_TEST_ADMIN_PASSWORD)
    os.environ["ADMIN_PASSWORD"] = ""

    engine = create_async_engine(database_url, echo=False)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    from alembic import command
    from alembic.config import Config

    backend_dir = Path(__file__).resolve().parent.parent
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", database_url_str)
    command.upgrade(cfg, "head")

    session.stash[_PG_KEY] = pg
    session.stash[_ENGINE_KEY] = engine
    session.stash[_SESSION_FACTORY_KEY] = session_factory


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    pg = session.stash.get(_PG_KEY, None)
    if pg is not None:
        pg.stop()


@pytest_asyncio.fixture
async def db_session(request: pytest.FixtureRequest) -> AsyncSession:
    factory = request.session.stash[_SESSION_FACTORY_KEY]
    async with factory() as session:
        yield session
        await session.rollback()


@pytest_asyncio.fixture
async def client(db_session: AsyncSession) -> AsyncClient:
    """Authenticated client — verify_token overridden to bypass auth.

    Use for testing endpoint logic, not auth itself.
    """
    from app.api.deps import verify_token
    from app.db.session import get_db
    from app.main import app

    async def override_get_db() -> Any:
        yield db_session

    def override_verify_token() -> str:
        return "test-admin"

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[verify_token] = override_verify_token
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def anon_client(db_session: AsyncSession) -> AsyncClient:
    """Unauthenticated client — real auth enforcement.

    Use for testing /auth endpoints and 401 paths.
    """
    from app.db.session import get_db
    from app.main import app

    async def override_get_db() -> Any:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest.fixture
def auth_headers() -> dict[str, str]:
    """Valid Bearer header for protected endpoints."""
    from app.core.security import create_access_token

    token = create_access_token("test-admin")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def test_admin_password() -> str:
    """Plaintext test admin password matching the hash set in pytest_sessionstart."""
    return _TEST_ADMIN_PASSWORD
