from __future__ import annotations

import pytest

from app.domain.priority import (
    compute_priority,
    describe_priority,
    match_confidence,
    product_for_service,
)


def test_service_product_mapping_is_case_insensitive() -> None:
    assert product_for_service("Apache") == "apache_http_server"
    assert product_for_service("  nginx ") == "nginx"
    assert product_for_service("unknown-service") is None


def test_match_confidence_values() -> None:
    assert match_confidence("cpe") == 0.95
    assert match_confidence("keyword") == 0.55
    assert match_confidence("other") == 0.35


def test_priority_weights_are_explainable() -> None:
    # CVSS 10*5=50 + EPSS 1*20 + KEV 25 + confidence 1*5 = 100
    assert compute_priority(10.0, 1.0, True, 1.0) == 100
    assert compute_priority(0.0, 0.0, False, 0.0) == 0
    assert compute_priority(9.8, 0.9, True, 0.95) == 97
    # Clamping for bad upstream values
    assert compute_priority(99.0, -1.0, False, 0.0) == 50
    assert compute_priority(-5.0, 5.0, False, 2.0) == 25


def test_priority_never_drops_below_zero_or_above_100() -> None:
    assert 0 <= compute_priority(1, None, False, 0) <= 100
    assert compute_priority(10, 1, True, 1) == 100


def test_normalize_evidence_rejects_http_protocol_versions() -> None:
    from app.domain.priority import normalize_evidence

    assert normalize_evidence("http", "1.1") == ("http", "")
    assert normalize_evidence("HTTPS", "2.0") == ("https", "")
    assert normalize_evidence("httpd", "2.4.49") == ("apache", "2.4.49")
    assert normalize_evidence("nginx", "1.24.0") == ("nginx", "1.24.0")
    assert normalize_evidence(" openssh ", "8.9p1") == ("openssh", "8.9p1")


@pytest.mark.asyncio
async def test_query_nvd_ignores_http_protocol_version_without_network() -> None:
    from app.services.cve_service import query_nvd

    assert await query_nvd("http", "1.1") == []


def test_describe_priority_mentions_every_factor() -> None:
    text = describe_priority(9.8, 0.73, True, "cpe", 0.95)
    assert "CVSS 9.8" in text
    assert "EPSS 73.0%" in text
    assert "KEV CISA" in text
    assert "CPE 95%" in text

    no_epss = describe_priority(5.0, None, False, "keyword", 0.55)
    assert "EPSS sin dato" in no_epss
    assert "no KEV" in no_epss
    assert "palabra clave 55%" in no_epss
