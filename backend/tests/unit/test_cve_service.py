from __future__ import annotations

import pytest
import respx
import httpx

from app.db.models.scan import Severity
from app.services.cve_service import _severity_from_score, query_nvd, enrich_with_cves


class TestSeverityFromScore:
    def test_critical(self):
        assert _severity_from_score(9.0) == Severity.CRITICAL

    def test_high(self):
        assert _severity_from_score(7.0) == Severity.HIGH

    def test_medium(self):
        assert _severity_from_score(4.0) == Severity.MEDIUM

    def test_low(self):
        assert _severity_from_score(0.1) == Severity.LOW

    def test_none(self):
        assert _severity_from_score(0.0) == Severity.NONE

    def test_critical_boundary(self):
        assert _severity_from_score(8.9) == Severity.HIGH

    def test_critical_exact_9(self):
        assert _severity_from_score(9.0) == Severity.CRITICAL


NVD_RESPONSE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-41773",
                "descriptions": [{"lang": "en", "value": "Path traversal in Apache 2.4.49"}],
                "published": "2021-10-05T09:15:00.000",
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 9.8}}
                    ]
                },
            }
        }
    ]
}


@pytest.mark.asyncio
@respx.mock
async def test_query_nvd_returns_cves():
    from app.core.config import settings

    respx.get(settings.nvd_api_url).mock(
        return_value=httpx.Response(200, json=NVD_RESPONSE)
    )

    results = await query_nvd("apache", "2.4.49")

    assert len(results) == 1
    assert results[0]["cve_id"] == "CVE-2021-41773"
    assert results[0]["cvss_score"] == 9.8
    assert results[0]["severity"] == Severity.CRITICAL
    assert results[0]["published_date"] == "2021-10-05"


@pytest.mark.asyncio
@respx.mock
async def test_query_nvd_empty_service_returns_empty():
    results = await query_nvd("", "")
    assert results == []


@pytest.mark.asyncio
@respx.mock
async def test_query_nvd_http_error_returns_empty():
    from app.core.config import settings

    respx.get(settings.nvd_api_url).mock(
        return_value=httpx.Response(500)
    )

    results = await query_nvd("nginx", "1.18.0")
    assert results == []


@pytest.mark.asyncio
@respx.mock
async def test_enrich_with_cves_adds_vulnerabilities_key():
    from app.core.config import settings

    respx.get(settings.nvd_api_url).mock(
        return_value=httpx.Response(200, json=NVD_RESPONSE)
    )

    ports = [{"port": 80, "service": "apache", "version": "2.4.49", "state": "open"}]
    result = await enrich_with_cves(ports)

    assert "vulnerabilities" in result[0]
    assert len(result[0]["vulnerabilities"]) == 1
