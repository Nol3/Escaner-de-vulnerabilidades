from __future__ import annotations

from celery import Celery
from celery.schedules import crontab
from celery.signals import worker_process_init, worker_process_shutdown

from app.core.config import settings
from app.workers.runtime import runtime

celery_app = Celery(
    "vuln_scanner",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["app.workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    worker_prefetch_multiplier=1,
    beat_schedule={
        "mark-stale-scans-every-5min": {
            "task": "app.workers.tasks.mark_stale_scans",
            "schedule": crontab(minute="*/5"),
        },
        "run-scheduled-scans-every-minute": {
            "task": "app.workers.tasks.run_scheduled_scans",
            "schedule": crontab(minute="*"),
        },
    },
)


@worker_process_init.connect
def _init_worker_runtime(**_kwargs: object) -> None:
    runtime.start()


@worker_process_shutdown.connect
def _shutdown_worker_runtime(**_kwargs: object) -> None:
    runtime.stop()
