from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from html import escape as html_escape
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.db.models.scan import Scan, Severity
from app.domain.priority import describe_priority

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


def _safe_num(value: object, default: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return float(value)


def _safe_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return value


def _safe_optional_num(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _safe_str(value: object, default: str = "") -> str:
    return value if isinstance(value, str) else default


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


def _as_severity(value: object) -> Severity:
    if isinstance(value, Severity):
        return value
    if isinstance(value, str):
        try:
            return Severity(value.upper())
        except ValueError:
            return Severity.NONE
    return Severity.NONE


def generate_report_html(scan: Scan) -> str:
    template = _TEMPLATE_PATH.read_text()

    open_ports = [p for p in scan.ports if getattr(p, "state", "") == "open"]
    severity_counts = {s: 0 for s in Severity}
    vuln_entries: list[dict[str, Any]] = []

    for port in open_ports:
        for vuln in port.vulnerabilities:
            sev = _as_severity(vuln.severity)
            severity_counts[sev] += 1
            cvss = _safe_num(vuln.cvss_score)
            epss = _safe_optional_num(getattr(vuln, "epss_score", None))
            is_kev = bool(getattr(vuln, "is_kev", False))
            matched_by = _safe_str(getattr(vuln, "matched_by", "keyword"), "keyword")
            confidence = _safe_num(getattr(vuln, "confidence", 0.5), 0.5)
            priority = _safe_int(getattr(vuln, "priority", 0))
            vuln_entries.append(
                {
                    "port": port,
                    "vuln": vuln,
                    "sev": sev,
                    "cvss": cvss,
                    "epss": epss,
                    "is_kev": is_kev,
                    "matched_by": matched_by,
                    "confidence": confidence,
                    "priority": priority,
                    "reason": describe_priority(
                        cvss, epss, is_kev, matched_by, confidence
                    ),
                }
            )

    vuln_entries.sort(
        key=lambda e: (e["priority"], e["cvss"], -len(_safe_str(e["vuln"].cve_id))),
        reverse=True,
    )

    vuln_rows = ""
    for entry in vuln_entries:
        port = entry["port"]
        vuln = entry["vuln"]
        cve_id = _safe_str(vuln.cve_id)
        cve_href = f"https://nvd.nist.gov/vuln/detail/{quote(cve_id, safe='')}"
        vuln_rows += f"""
            <tr>
                <td><strong>{_esc(entry['priority'])}</strong></td>
                <td>{_esc(port.port)}/{_esc(port.service)}</td>
                <td><a href="{_esc(cve_href)}">{_esc(cve_id)}</a></td>
                <td>{_esc(entry['cvss'])}</td>
                <td>{_badge(entry['sev'])}</td>
                <td style="max-width:300px;font-size:12px">{_esc(_safe_str(vuln.description)[:200])}</td>
                <td style="max-width:220px;font-size:10px;color:#475569">{_esc(entry['reason'])}</td>
            </tr>"""

    top_findings_rows = ""
    for entry in vuln_entries[:5]:
        port = entry["port"]
        vuln = entry["vuln"]
        cve_id = _safe_str(vuln.cve_id)
        cve_href = f"https://nvd.nist.gov/vuln/detail/{quote(cve_id, safe='')}"
        epss_display = (
            "—"
            if entry["epss"] is None
            else f"{entry['epss'] * 100:.1f}%"
        )
        top_findings_rows += f"""
            <tr>
                <td><strong>{_esc(entry['priority'])}</strong></td>
                <td><a href="{_esc(cve_href)}">{_esc(cve_id)}</a></td>
                <td>{_esc(port.port)}/{_esc(port.service)}</td>
                <td>{_esc(entry['cvss'])}</td>
                <td>{_esc(epss_display)}</td>
                <td>{'Sí' if entry['is_kev'] else 'No'}</td>
                <td style="font-size:11px">{_esc(entry['reason'])}</td>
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
            <td style="font-family:monospace;font-size:11px;max-width:280px;overflow:hidden">{_esc(_safe_str(port.banner)[:80] or "—")}</td>
        </tr>"""

    if severity_counts[Severity.CRITICAL] > 0:
        risk_level = "CRITICAL"
    elif severity_counts[Severity.HIGH] > 0:
        risk_level = "HIGH"
    elif severity_counts[Severity.MEDIUM] > 0:
        risk_level = "MEDIUM"
    elif severity_counts[Severity.LOW] > 0:
        risk_level = "LOW"
    else:
        risk_level = "INFORMATIONAL"

    if vuln_entries:
        top = vuln_entries[0]
        top_cve = _safe_str(top["vuln"].cve_id)
        top_reason = top["reason"]
        executive_summary = (
            f"Se identificaron {len(vuln_entries)} coincidencias CVE en "
            f"{len(open_ports)} puertos abiertos del objetivo {scan.target_ip}. "
            f"El hallazgo de mayor prioridad es {top_cve} "
            f"(prioridad {top['priority']}/100): {top_reason}. "
            "La prioridad combina CVSS, EPSS, inclusión en CISA KEV y confianza "
            "del emparejamiento CPE/palabra clave; es una guía de triage, no una "
            "prueba de explotabilidad."
        )
    else:
        executive_summary = (
            f"No se asociaron CVEs a los {len(open_ports)} puertos abiertos "
            f"del objetivo {scan.target_ip} con las firmas y versiones detectadas. "
            "Esto no demuestra ausencia de vulnerabilidades: el escaneo no es "
            "autenticado y no realiza explotación."
        )

    finished = scan.finished_at or datetime.now(timezone.utc)
    duration_s = _safe_num(getattr(scan, "duration_ms", 0)) / 1000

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
        risk_level   = _esc(risk_level),
        risk_class   = _esc(risk_level.lower()),
        executive_summary = _esc(executive_summary),
        top_findings_rows = top_findings_rows or (
            "<tr><td colspan='7'>No CVE matches to prioritize</td></tr>"
        ),
        port_rows    = port_rows or "<tr><td colspan='5'>No open ports found</td></tr>",
        vuln_rows    = vuln_rows or (
            "<tr><td colspan='7'>No vulnerabilities matched</td></tr>"
        ),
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
        "cve_id", "severity", "cvss_score", "priority",
        "matched_by", "confidence", "published_date", "description",
    ])
    for port in scan.ports:
        if port.state == "open" and port.vulnerabilities:
            for vuln in port.vulnerabilities:
                writer.writerow([
                    port.port, _csv_safe(port.state), _csv_safe(port.service),
                    _csv_safe(port.version), _csv_safe(vuln.cve_id),
                    _csv_safe(vuln.severity.value), vuln.cvss_score,
                    _safe_int(getattr(vuln, "priority", 0)),
                    _csv_safe(_safe_str(getattr(vuln, "matched_by", "keyword"), "keyword")),
                    _safe_num(getattr(vuln, "confidence", 0.0)),
                    _csv_safe(vuln.published_date), _csv_safe(vuln.description),
                ])
        elif port.state == "open":
            writer.writerow([
                port.port, _csv_safe(port.state), _csv_safe(port.service),
                _csv_safe(port.version), "", "", "", "", "", "", "", "",
            ])
    return output.getvalue().encode("utf-8")
