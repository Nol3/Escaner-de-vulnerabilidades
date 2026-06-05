from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from pathlib import Path

from weasyprint import HTML

from app.db.models.scan import Scan, Severity

_TEMPLATE_PATH = Path(__file__).parent.parent / "templates" / "report.html"

_SEV_COLOR = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH:     "#f97316",
    Severity.MEDIUM:   "#eab308",
    Severity.LOW:      "#3b82f6",
    Severity.NONE:     "#6b7280",
}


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
            vuln_rows += f"""
            <tr>
                <td>{port.port}/{port.service}</td>
                <td><a href="https://nvd.nist.gov/vuln/detail/{vuln.cve_id}">{vuln.cve_id}</a></td>
                <td>{vuln.cvss_score}</td>
                <td>{_badge(vuln.severity)}</td>
                <td style="max-width:320px;font-size:12px">{vuln.description[:200]}</td>
            </tr>"""

    port_rows = ""
    for port in open_ports:
        vuln_count = len(port.vulnerabilities)
        port_rows += f"""
        <tr>
            <td><strong>{port.port}</strong></td>
            <td>{port.service or "unknown"}</td>
            <td style="font-family:monospace;font-size:12px">{port.version or "—"}</td>
            <td>{vuln_count}</td>
            <td style="font-family:monospace;font-size:11px;max-width:280px;overflow:hidden">{port.banner[:80] or "—"}</td>
        </tr>"""

    severity_counts = {s: 0 for s in Severity}
    for port in open_ports:
        for vuln in port.vulnerabilities:
            severity_counts[vuln.severity] += 1

    finished = scan.finished_at or datetime.now(timezone.utc)
    duration_s = scan.duration_ms / 1000

    return template.format(
        scan_id      = scan.id,
        target_ip    = scan.target_ip,
        hostname     = getattr(scan.asset, "subnet", "—"),
        scan_date    = finished.strftime("%Y-%m-%d %H:%M UTC"),
        duration     = f"{duration_s:.1f}s",
        open_count   = len(open_ports),
        critical     = severity_counts[Severity.CRITICAL],
        high         = severity_counts[Severity.HIGH],
        medium       = severity_counts[Severity.MEDIUM],
        low          = severity_counts[Severity.LOW],
        port_rows    = port_rows or "<tr><td colspan='5'>No open ports found</td></tr>",
        vuln_rows    = vuln_rows or "<tr><td colspan='5'>No vulnerabilities matched</td></tr>",
    )


def generate_pdf(scan: Scan) -> bytes:
    html_content = generate_report_html(scan)
    return HTML(string=html_content).write_pdf()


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
                    port.port, port.state, port.service, port.version,
                    vuln.cve_id, vuln.severity.value, vuln.cvss_score,
                    vuln.published_date, vuln.description,
                ])
        elif port.state == "open":
            writer.writerow([port.port, port.state, port.service, port.version, "", "", "", "", ""])
    return output.getvalue().encode("utf-8")
