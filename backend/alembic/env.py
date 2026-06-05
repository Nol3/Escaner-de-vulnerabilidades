from __future__ import annotations

import asyncio
import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy.ext.asyncio import create_async_engine

from app.db.models.scan import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_db_url() -> str:
    # Highest precedence: explicit DATABASE_URL (used by tests / CI).
    env_url = os.environ.get("DATABASE_URL")
    if env_url:
        return env_url

    # Next: Pydantic settings (resolves from backend/.env).
    try:
        from app.core.config import settings

        if settings.database_url:
            return settings.database_url
    except Exception:
        pass

    # Fallback: legacy DB_USER/DB_PASS/... form.
    if "DB_USER" in os.environ and "DB_PASS" in os.environ:
        return (
            f"postgresql+asyncpg://{os.environ['DB_USER']}:{os.environ['DB_PASS']}"
            f"@{os.environ.get('DB_HOST', 'localhost')}:{os.environ.get('DB_PORT', '5432')}"
            f"/{os.environ.get('DB_NAME', 'vuln_scanner')}"
        )

    raise RuntimeError("No database URL available for Alembic (set DATABASE_URL).")


DB_URL = _resolve_db_url()


def run_migrations_offline() -> None:
    context.configure(
        url=DB_URL,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    connectable = create_async_engine(DB_URL)
    async with connectable.connect() as connection:
        await connection.run_sync(
            lambda sync_conn: context.configure(
                connection=sync_conn,
                target_metadata=target_metadata,
            )
        )
        async with connection.begin():
            await connection.run_sync(lambda _: context.run_migrations())
    await connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
