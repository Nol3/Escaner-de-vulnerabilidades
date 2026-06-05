from __future__ import annotations

import asyncio
import pytest
from unittest.mock import AsyncMock, patch

from app.services.discover_service import discover_hosts, MAX_NETWORK_HOSTS


class TestDiscoverHosts:
    @pytest.mark.asyncio
    async def test_invalid_cidr_raises_value_error(self):
        with pytest.raises(ValueError, match="Invalid CIDR"):
            await discover_hosts("not-a-cidr")

    @pytest.mark.asyncio
    async def test_network_too_large_raises_value_error(self):
        # /8 has 16 million hosts — way over MAX_NETWORK_HOSTS (1024)
        with pytest.raises(ValueError, match="too large"):
            await discover_hosts("10.0.0.0/8")

    @pytest.mark.asyncio
    async def test_max_network_boundary_accepted(self):
        # /22 = 1022 hosts, just under the 1024 limit
        with patch("app.services.discover_service._probe_host", return_value=False):
            result = await discover_hosts("10.0.0.0/22")
        assert result == []

    @pytest.mark.asyncio
    async def test_live_hosts_returned(self):
        async def fake_probe(ip: str) -> bool:
            return ip == "192.168.1.1"

        with patch("app.services.discover_service._probe_host", side_effect=fake_probe):
            result = await discover_hosts("192.168.1.0/30")

        assert "192.168.1.1" in result

    @pytest.mark.asyncio
    async def test_no_live_hosts_returns_empty(self):
        with patch("app.services.discover_service._probe_host", return_value=False):
            result = await discover_hosts("10.0.0.0/30")
        assert result == []

    @pytest.mark.asyncio
    async def test_all_hosts_live(self):
        with patch("app.services.discover_service._probe_host", return_value=True):
            result = await discover_hosts("192.168.1.0/30")
        # /30 has 2 usable hosts: .1 and .2
        assert len(result) == 2

    @pytest.mark.asyncio
    async def test_cidr_with_host_bits_uses_network_address(self):
        # strict=False means 192.168.1.1/24 is treated as 192.168.1.0/24
        with patch("app.services.discover_service._probe_host", return_value=False):
            result = await discover_hosts("192.168.1.1/24")
        assert result == []

    @pytest.mark.asyncio
    async def test_single_host_slash32(self):
        # Python ipaddress: /32 yields the single host address
        with patch("app.services.discover_service._probe_host", return_value=True):
            result = await discover_hosts("10.0.0.1/32")
        assert result == ["10.0.0.1"]


class TestProbeHost:
    @pytest.mark.asyncio
    async def test_open_port_returns_true(self):
        mock_writer = AsyncMock()
        mock_writer.wait_closed = AsyncMock()

        with patch(
            "asyncio.open_connection",
            return_value=(AsyncMock(), mock_writer),
        ):
            from app.services.discover_service import _probe_host
            result = await _probe_host("10.0.0.1")
        assert result is True

    @pytest.mark.asyncio
    async def test_all_ports_refused_returns_false(self):
        with patch(
            "asyncio.open_connection",
            side_effect=ConnectionRefusedError,
        ):
            from app.services.discover_service import _probe_host
            result = await _probe_host("10.0.0.1")
        assert result is False

    @pytest.mark.asyncio
    async def test_timeout_returns_false(self):
        async def slow_connect(*args, **kwargs):
            await asyncio.sleep(10)
            return AsyncMock(), AsyncMock()

        with patch("asyncio.open_connection", side_effect=asyncio.TimeoutError):
            from app.services.discover_service import _probe_host
            result = await _probe_host("10.0.0.1")
        assert result is False
