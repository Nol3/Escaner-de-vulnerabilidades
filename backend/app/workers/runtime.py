from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any, TypeVar

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import settings

T = TypeVar("T")


class WorkerRuntime:
    """One event loop and async engine per worker process.

    SQLAlchemy's asyncpg pool is bound to the loop that created its connections.
    Calling asyncio.run() per Celery task leaves pooled connections attached to
    a closed loop, so the next task in the same worker process fails. Reusing a
    long-lived loop per process keeps the pool valid across tasks.
    """

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._engine: AsyncEngine | None = None
        self._sessions: async_sessionmaker[AsyncSession] | None = None

    def start(self) -> None:
        if self._loop is not None:
            return
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        self._engine = create_async_engine(
            settings.database_url,
            pool_pre_ping=True,
            pool_size=5,
            max_overflow=5,
        )
        self._sessions = async_sessionmaker(self._engine, expire_on_commit=False)

    def run(self, coro: Coroutine[Any, Any, T]) -> T:
        self.start()
        assert self._loop is not None
        return self._loop.run_until_complete(coro)

    def sessions(self) -> async_sessionmaker[AsyncSession]:
        self.start()
        assert self._sessions is not None
        return self._sessions

    def stop(self) -> None:
        if self._loop is None:
            return
        if self._engine is not None:
            self._loop.run_until_complete(self._engine.dispose())
        self._loop.close()
        self._loop = None
        self._engine = None
        self._sessions = None


runtime = WorkerRuntime()
