from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.schemas.schedule import ScheduleCreate, ScheduleResponse


class TestScheduleCreate:
    def test_valid_schedule(self):
        s = ScheduleCreate(asset_id=1, target_ip="1.2.3.4", interval_hours=24)
        assert s.interval_hours == 24
        assert s.port_start == 1
        assert s.port_end == 1024

    def test_interval_too_small_raises(self):
        with pytest.raises(ValidationError):
            ScheduleCreate(asset_id=1, target_ip="1.2.3.4", interval_hours=0)

    def test_interval_too_large_raises(self):
        with pytest.raises(ValidationError):
            ScheduleCreate(asset_id=1, target_ip="1.2.3.4", interval_hours=9000)

    def test_empty_target_ip_raises(self):
        with pytest.raises(ValidationError):
            ScheduleCreate(asset_id=1, target_ip="  ", interval_hours=24)

    def test_invalid_target_ip_raises(self):
        with pytest.raises(ValidationError):
            ScheduleCreate(asset_id=1, target_ip="not-an-ip", interval_hours=24)
        with pytest.raises(ValidationError):
            ScheduleCreate(asset_id=1, target_ip="127.0.0.1", interval_hours=24)

    def test_udp_schedule_rejected(self):
        with pytest.raises(ValidationError):
            ScheduleCreate(asset_id=1, target_ip="1.2.3.4", interval_hours=24, udp=True)

    def test_port_order_validated(self):
        with pytest.raises(ValidationError):
            ScheduleCreate(
                asset_id=1, target_ip="1.2.3.4", interval_hours=24,
                port_start=443, port_end=80,
            )

    def test_target_ip_stripped(self):
        s = ScheduleCreate(asset_id=1, target_ip="  1.2.3.4  ", interval_hours=24)
        assert s.target_ip == "1.2.3.4"

    def test_invalid_port_range(self):
        with pytest.raises(ValidationError):
            ScheduleCreate(asset_id=1, target_ip="1.2.3.4", interval_hours=24, port_start=0)

    def test_custom_first_run(self):
        first_run = datetime.now(timezone.utc) + timedelta(hours=2)
        s = ScheduleCreate(asset_id=1, target_ip="1.2.3.4", interval_hours=24, first_run_at=first_run)
        assert s.first_run_at == first_run

    def test_defaults(self):
        s = ScheduleCreate(asset_id=1, target_ip="1.2.3.4", interval_hours=1)
        assert s.banner_grab is True
        assert s.udp is False
        assert s.first_run_at is None


class TestScheduleResponse:
    def test_from_orm(self):
        from unittest.mock import MagicMock
        now = datetime.now(timezone.utc)
        mock = MagicMock()
        mock.id = 1
        mock.asset_id = 2
        mock.target_ip = "1.2.3.4"
        mock.interval_hours = 24
        mock.port_start = 1
        mock.port_end = 1024
        mock.banner_grab = True
        mock.udp = False
        mock.next_run_at = now + timedelta(hours=24)
        mock.is_active = True
        mock.created_at = now
        r = ScheduleResponse.model_validate(mock)
        assert r.id == 1
        assert r.interval_hours == 24
        assert r.is_active is True
