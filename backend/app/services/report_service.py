from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from html import escape as html_escape
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.db.models.scan import Scan, Severity

_TEMPLATE_PATH = Path(__file__).parent.parent / "templates" / "report.html"

_SEV_COLOR = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH:     "#f97316",
    Severity.MEDIUM:   "#eab308",
    Severity.LOW:      "#3b82f6",
    Severity.NONE:     "#6b7280",
}


def _esc(value: object) -> str:
    """Escape any dynamic value before inserting it into the HTML report."""
    return html_escape(str(value), quote=True)


def _csv_safe(value: Any) -> Any:
    """Neutralize spreadsheet formula injection (CSV/Excel/LibreOffice)."""
    if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _badge(sev: Severity) -> str:
    color = _SEV_COLOR.get(sev, "#6b7280")
    return (
        f'<span style="background:{color};color:#fff;padding:2px 8px;'
        f'border-radius:4px;font-size:11px;font-weight:600">{sev.value}</span>'
    )


def generate_report_html(scan: Scan) -> str:
    template = _TEMPLATE_PATH.read_text()

    open_ports = [p for p in scan.ports if p.state == "open"]

    vuln_rows = ""
    for port in open_ports:
        for vuln in port.vulnerabilities:
            cve_id = str(vuln.cve_id)
            cve_href = f"https://nvd.nist.gov/vuln/detail/{quote(cve_id, safe='')}"
            vuln_rows += f"""
            <tr>
                <td>{_esc(port.port)}/{_esc(port.service)}</td>
                <td><a href="{_esc(cve_href)}">{_esc(cve_id)}</a></td>
                <td>{_esc(vuln.cvss_score)}</td>
                <td>{_badge(vuln.severity)}</td>
                <td style="max-width:320px;font-size:12px">{_esc(vuln.description[:200])}</td>
            </tr>"""

    port_rows = ""
    for port in open_ports:
        vuln_count = len(port.vulnerabilities)
        port_rows += f"""
        <tr>
            <td><strong>{_esc(port.port)}</strong></td>
            <td>{_esc(port.service or "unknown")}</td>
            <td style="font-family:monospace;font-size:12px">{_esc(port.version or "—")}</td>
            <td>{_esc(vuln_count)}</td>
            <td style="font-family:monospace;font-size:11px;max-width:280px;overflow:hidden">{_esc(port.banner[:80] or "—")}</td>
        </tr>"""

    severity_counts = {s: 0 for s in Severity}
    for port in open_ports:
        for vuln in port.vulnerabilities:
            severity_counts[vuln.severity] += 1

    finished = scan.finished_at or datetime.now(timezone.utc)
    duration_s = scan.duration_ms / 1000

    return template.format(
        scan_id      = _esc(scan.id),
        target_ip    = _esc(scan.target_ip),
        hostname     = _esc(getattr(scan.asset, "subnet", "—")),
        scan_date    = _esc(finished.strftime("%Y-%m-%d %H:%M UTC")),
        duration     = _esc(f"{duration_s:.1f}s"),
        open_count   = _esc(len(open_ports)),
        critical     = severity_counts[Severity.CRITICAL],
        high         = severity_counts[Severity.HIGH],
        medium       = severity_counts[Severity.MEDIUM],
        low          = severity_counts[Severity.LOW],
        port_rows    = port_rows or "<tr><td colspan='5'>No open ports found</td></tr>",
        vuln_rows    = vuln_rows or "<tr><td colspan='5'>No vulnerabilities matched</td></tr>",
    )


def generate_pdf(scan: Scan) -> bytes:
    # Import lazily so the API can boot on machines without Pango/Cairo
    # (PDF generation still requires the WeasyPrint system libraries).
    from typing import cast

    from weasyprint import HTML, default_url_fetcher

    def safe_url_fetcher(url: str, *args: Any, **kwargs: Any) -> Any:
        # The report is self-contained: allow only inline data: resources.
        # Block file://, http(s)://, etc. so a malicious field can never make
        # WeasyPrint read local files or perform SSRF.
        if not url.startswith("data:"):
            raise ValueError(f"Blocked external resource in report: {url[:100]}")
        return default_url_fetcher(url, *args, **kwargs)

    html_content = generate_report_html(scan)
    document = HTML(string=html_content, url_fetcher=safe_url_fetcher)
    return cast(bytes, document.write_pdf())


def generate_csv(scan: Scan) -> bytes:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "port", "state", "service", "version",
        "cve_id", "severity", "cvss_score", "published_date", "description",
    ])
    for port in scan.ports:
        if port.state == "open" and port.vulnerabilities:
            for vuln in port.vulnerabilities:
                writer.writerow([
                    port.port, _csv_safe(port.state), _csv_safe(port.service),
                    _csv_safe(port.version), _csv_safe(vuln.cve_id),
                    _csv_safe(vuln.severity.value), vuln.cvss_score,
                    _csv_safe(vuln.published_date), _csv_safe(vuln.description),
                ])
        elif port.state == "open":
            writer.writerow([
                port.port, _csv_safe(port.state), _csv_safe(port.service),
                _csv_safe(port.version), "", "", "", "", "",
            ])
    return output.getvalue().encode("utf-8")
