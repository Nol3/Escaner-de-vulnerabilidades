from __future__ import annotations

from celery import Celery
from celery.schedules import crontab

from app.core.config import settings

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
