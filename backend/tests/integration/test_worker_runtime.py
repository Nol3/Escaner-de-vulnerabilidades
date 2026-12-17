from __future__ import annotations

from sqlalchemy import text


def test_worker_runtime_reuses_loop_across_sequential_tasks() -> None:
    """Two asyncio.run-style calls on one WorkerRuntime must both succeed."""
    from app.workers.runtime import WorkerRuntime

    runtime = WorkerRuntime()

    async def one(index: int) -> int:
        async with runtime.sessions()() as session:
            result = await session.execute(
                text("SELECT CAST(:value AS INTEGER)"), {"value": index}
            )
            return int(result.scalar_one())

    try:
        assert runtime.run(one(1)) == 1
        assert runtime.run(one(2)) == 2
        assert runtime.run(one(3)) == 3
    finally:
        runtime.stop()
