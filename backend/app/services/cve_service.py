from __future__ import annotations

import httpx

from app.core.config import settings
from app.db.models.scan import Severity


def _severity_from_score(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.NONE


async def query_nvd(service: str, version: str) -> list[dict]:
    if not service or not version:
        return []

    keyword = f"{service} {version}"
    params: dict[str, str | int] = {
        "keywordSearch": keyword,
        "resultsPerPage": 5,
    }
    headers = {}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key

    async with httpx.AsyncClient(timeout=10) as client:
        try:
            resp = await client.get(settings.nvd_api_url, params=params, headers=headers)
            resp.raise_for_status()
        except httpx.HTTPError:
            return []

    data = resp.json()
    results: list[dict] = []

    for vuln in data.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")
        desc   = next(
            (d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"),
            "",
        )
        metrics = cve.get("metrics", {})
        score   = 0.0
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                score = metrics[key][0]["cvssData"]["baseScore"]
                break

        results.append(
            {
                "cve_id":         cve_id,
                "description":    desc,
                "severity":       _severity_from_score(score),
                "cvss_score":     score,
                "published_date": cve.get("published", "")[:10],
            }
        )

    return results


async def enrich_with_cves(ports: list[dict]) -> list[dict]:
    for port in ports:
        cves = await query_nvd(port.get("service", ""), port.get("version", ""))
        port["vulnerabilities"] = cves
    return ports
