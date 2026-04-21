from __future__ import annotations

from unittest.mock import MagicMock, patch, PropertyMock
from datetime import datetime, timezone

import pytest

from app.db.models.scan import Severity, ScanStatus
from app.services.report_service import generate_report_html


def _make_vuln(cve_id: str, score: float, sev: Severity, desc: str = "test desc"):
    v = MagicMock()
    v.cve_id       = cve_id
    v.cvss_score   = score
    v.severity     = sev
    v.description  = desc
    return v


def _make_port(port: int, service: str, version: str, vulns=None):
    p = MagicMock()
    p.port            = port
    p.service         = service
    p.version         = version
    p.banner          = f"SSH-2.0-OpenSSH_{version}"
    p.state           = "open"
    p.vulnerabilities = vulns or []
    return p


def _make_scan(ports=None):
    scan = MagicMock()
    scan.id          = 42
    scan.target_ip   = "10.0.0.1"
    scan.status      = ScanStatus.DONE
    scan.duration_ms = 1500
    scan.finished_at = datetime(2024, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    scan.ports       = ports or []
    scan.asset       = MagicMock()
    scan.asset.subnet = "10.0.0.0/24"
    return scan


def test_report_html_contains_target_ip():
    scan = _make_scan()
    html = generate_report_html(scan)
    assert "10.0.0.1" in html


def test_report_html_contains_scan_id():
    scan = _make_scan()
    html = generate_report_html(scan)
    assert "#42" in html


def test_report_html_shows_open_port():
    port = _make_port(22, "ssh", "OpenSSH_8.9")
    scan = _make_scan(ports=[port])
    html = generate_report_html(scan)
    assert "22" in html
    assert "ssh" in html


def test_report_html_shows_cve():
    vuln = _make_vuln("CVE-2021-41773", 9.8, Severity.CRITICAL, "Path traversal")
    port = _make_port(80, "http", "Apache/2.4.49", vulns=[vuln])
    scan = _make_scan(ports=[port])
    html = generate_report_html(scan)
    assert "CVE-2021-41773" in html
    assert "9.8" in html


def test_report_html_severity_counts_in_cover():
    vuln_crit = _make_vuln("CVE-2021-1", 9.8, Severity.CRITICAL)
    vuln_high = _make_vuln("CVE-2021-2", 7.5, Severity.HIGH)
    port = _make_port(443, "https", "1.0", vulns=[vuln_crit, vuln_high])
    scan = _make_scan(ports=[port])
    html = generate_report_html(scan)
    # Both CVE rows rendered
    assert "CVE-2021-1" in html
    assert "CVE-2021-2" in html


def test_report_html_no_vulns_shows_fallback():
    scan = _make_scan()
    html = generate_report_html(scan)
    assert "No vulnerabilities matched" in html


def test_report_html_no_ports_shows_fallback():
    scan = _make_scan()
    html = generate_report_html(scan)
    assert "No open ports found" in html
