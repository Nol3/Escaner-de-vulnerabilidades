from __future__ import annotations

from unittest.mock import MagicMock
from datetime import datetime, timezone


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


def test_report_html_has_executive_summary_and_scope():
    vuln = _make_vuln("CVE-2021-41773", 9.8, Severity.CRITICAL, "Path traversal")
    vuln.priority = 97
    vuln.epss_score = 0.9
    vuln.is_kev = True
    vuln.matched_by = "cpe"
    vuln.confidence = 0.95
    port = _make_port(80, "http", "Apache/2.4.49", vulns=[vuln])
    scan = _make_scan(ports=[port])
    html = generate_report_html(scan)
    assert "Executive Summary" in html
    assert "Overall risk" in html
    assert "CRITICAL" in html
    assert "Scope &amp; method" in html
    assert "Out of scope: exploitation" in html
    assert "Top findings by priority" in html
    assert "KEV CISA" in html
    assert "EPSS 90.0%" in html
    assert "CVE-2021-41773" in html
    # Footer lives in the @page bottom margin boxes: a fixed overlay used to collide
    # with the last lines of the Executive Summary / findings table.
    assert "@bottom-left" in html and "@bottom-right" in html
    assert 'content: "VulnScanner — Confidential"' in html
    assert 'content: "2024-06-01 12:00 UTC"' in html
    assert "@page :first" in html
    assert "position: fixed" not in html


def test_report_html_escapes_malicious_values():
    vuln = _make_vuln(
        "<script>alert(1)</script>",
        9.8,
        Severity.HIGH,
        "<img src=file:///etc/passwd>",
    )
    port = _make_port(80, '"><script>svc</script>', "<svg onload=alert(1)>", [vuln])
    port.banner = "<script>banner()</script>"
    scan = _make_scan(ports=[port])
    scan.target_ip = "<b>10.0.0.1</b>"
    html = generate_report_html(scan)

    assert "<script>" not in html
    assert "<img " not in html
    assert "<svg " not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img src=file:///etc/passwd&gt;" in html
    assert "&lt;b&gt;10.0.0.1&lt;/b&gt;" in html


def test_csv_neutralizes_formula_injection():
    import csv
    import io

    from app.services.report_service import generate_csv

    vuln = _make_vuln("=cmd|' /C calc'!A0", 9.8, Severity.CRITICAL, "@SUM(1+1)")
    vuln.published_date = "2026-01-01"
    port = _make_port(80, "+evil", "-danger", [vuln])
    port.state = "open"
    scan = _make_scan(ports=[port])
    text = generate_csv(scan).decode("utf-8")
    rows = list(csv.reader(io.StringIO(text)))
    data_row = rows[1]
    for cell in data_row:
        assert not (cell and cell[0] in ("=", "+", "-", "@"))
    assert data_row[2] == "'+evil"
    assert data_row[3] == "'-danger"


def test_generate_pdf_only_allows_data_resources(monkeypatch):
    import sys
    import types

    import pytest

    from app.services.report_service import generate_pdf

    seen: dict[str, object] = {}

    class FakeHTML:
        def __init__(self, *, string: str, url_fetcher):
            seen["string"] = string
            seen["url_fetcher"] = url_fetcher

        def write_pdf(self) -> bytes:
            return b"%PDF-1.4"

    def fake_fetcher(url: str, *args, **kwargs):
        seen["fetched"] = url
        return {"string": b"ok", "mime_type": "text/plain"}

    monkeypatch.setitem(
        sys.modules,
        "weasyprint",
        types.SimpleNamespace(HTML=FakeHTML, default_url_fetcher=fake_fetcher),
    )
    scan = _make_scan()
    assert generate_pdf(scan) == b"%PDF-1.4"

    fetcher = seen["url_fetcher"]
    assert callable(fetcher)
    with pytest.raises(ValueError):
        fetcher("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(ValueError):
        fetcher("file:///etc/passwd")
    fetcher("data:text/plain,hello")
    assert seen["fetched"] == "data:text/plain,hello"
