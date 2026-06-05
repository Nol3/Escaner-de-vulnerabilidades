from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.workers.tasks import _filter_new_critical_cves, _is_critical, _notify_new_critical

CRITICAL_A = {
    "cve_id": "CVE-2024-0001",
    "severity": "CRITICAL",
    "cvss_score": 9.8,
    "description": "Remote code execution via buffer overflow",
}
CRITICAL_B = {
    "cve_id": "CVE-2024-0002",
    "severity": "CRITICAL",
    "cvss_score": 9.1,
    "description": "Authentication bypass in login handler",
}
HIGH_C = {
    "cve_id": "CVE-2024-0003",
    "severity": "HIGH",
    "cvss_score": 7.5,
    "description": "Privilege escalation via path traversal",
}

PORTS = [
    {
        "port": 443,
        "state": "open",
        "vulnerabilities": [CRITICAL_A, CRITICAL_B, HIGH_C],
    }
]


class TestIsCritical:
    def test_string_critical(self):
        assert _is_critical({"severity": "CRITICAL"}) is True

    def test_enum_value_critical(self):
        mock_sev = MagicMock()
        mock_sev.value = "CRITICAL"
        assert _is_critical({"severity": mock_sev}) is True

    def test_high_not_critical(self):
        assert _is_critical({"severity": "HIGH"}) is False

    def test_missing_severity(self):
        assert _is_critical({}) is False


class TestFilterNewCriticalCves:
    def test_all_new_when_known_empty(self):
        result = _filter_new_critical_cves(PORTS, set())
        ids = {c["cve_id"] for c in result}
        assert ids == {"CVE-2024-0001", "CVE-2024-0002"}

    def test_excludes_known_cve(self):
        result = _filter_new_critical_cves(PORTS, {"CVE-2024-0001"})
        assert len(result) == 1
        assert result[0]["cve_id"] == "CVE-2024-0002"

    def test_empty_when_all_known(self):
        known = {"CVE-2024-0001", "CVE-2024-0002"}
        assert _filter_new_critical_cves(PORTS, known) == []

    def test_excludes_high_severity(self):
        result = _filter_new_critical_cves(PORTS, set())
        ids = {c["cve_id"] for c in result}
        assert "CVE-2024-0003" not in ids

    def test_empty_ports(self):
        assert _filter_new_critical_cves([], set()) == []

    def test_port_with_no_vulnerabilities(self):
        ports = [{"port": 80, "state": "open"}]
        assert _filter_new_critical_cves(ports, set()) == []


class TestNotifyNewCritical:
    @pytest.mark.asyncio
    async def test_no_dispatch_when_all_known(self):
        known = {"CVE-2024-0001", "CVE-2024-0002"}
        with patch("httpx.AsyncClient") as mock_client:
            await _notify_new_critical(PORTS, "10.0.0.1", known)
            mock_client.assert_not_called()

    @pytest.mark.asyncio
    async def test_no_dispatch_when_no_critical(self):
        ports = [{"port": 80, "state": "open", "vulnerabilities": [HIGH_C]}]
        with patch("httpx.AsyncClient") as mock_client:
            await _notify_new_critical(ports, "10.0.0.1", set())
            mock_client.assert_not_called()

    @pytest.mark.asyncio
    async def test_discord_called_for_new_critical(self):
        mock_response = AsyncMock()
        mock_post = AsyncMock(return_value=mock_response)
        mock_http = AsyncMock()
        mock_http.post = mock_post

        with (
            patch("app.workers.tasks.settings") as mock_settings,
            patch("httpx.AsyncClient") as mock_client,
            patch("app.workers.tasks._send_email_alert", new_callable=AsyncMock),
        ):
            mock_settings.discord_webhook_url = "https://discord.example/webhook"
            mock_settings.smtp_host = ""
            mock_client.return_value.__aenter__ = AsyncMock(return_value=mock_http)
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)

            await _notify_new_critical(PORTS, "10.0.0.1", set())

            mock_post.assert_called_once()
            payload = mock_post.call_args.kwargs["json"]["content"]
            assert "CVE-2024-0001" in payload
            assert "NEW CRITICAL" in payload

    @pytest.mark.asyncio
    async def test_discord_skipped_when_url_empty(self):
        mock_http = AsyncMock()

        with (
            patch("app.workers.tasks.settings") as mock_settings,
            patch("httpx.AsyncClient") as mock_client,
            patch("app.workers.tasks._send_email_alert", new_callable=AsyncMock),
        ):
            mock_settings.discord_webhook_url = ""
            mock_client.return_value.__aenter__ = AsyncMock(return_value=mock_http)
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)

            await _notify_new_critical(PORTS, "10.0.0.1", set())

            mock_http.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_only_new_cve_in_discord_payload(self):
        mock_post = AsyncMock()
        mock_http = AsyncMock()
        mock_http.post = mock_post

        with (
            patch("app.workers.tasks.settings") as mock_settings,
            patch("httpx.AsyncClient") as mock_client,
            patch("app.workers.tasks._send_email_alert", new_callable=AsyncMock),
        ):
            mock_settings.discord_webhook_url = "https://discord.example/webhook"
            mock_client.return_value.__aenter__ = AsyncMock(return_value=mock_http)
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)

            await _notify_new_critical(PORTS, "10.0.0.1", {"CVE-2024-0001"})

            payload = mock_post.call_args.kwargs["json"]["content"]
            assert "CVE-2024-0002" in payload
            assert "CVE-2024-0001" not in payload
