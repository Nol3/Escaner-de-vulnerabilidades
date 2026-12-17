from __future__ import annotations

import asyncio
import json
from typing import Any

import structlog

import httpx
from redis.asyncio import Redis

from app.core.config import settings
from app.db.models.scan import Severity

log = structlog.get_logger(__name__)

_NVD_TIMEOUT_SECONDS = 10.0
_NVD_MAX_RETRIES = 3
_NVD_BACKOFF_SECONDS = 2.0
_redis_client: Redis | None = None


def _get_redis() -> Redis | None:
    global _redis_client
    if _redis_client is None:
        try:
            _redis_client = Redis.from_url(
                settings.redis_url, decode_responses=True
            )
        except Exception as exc:  # pragma: no cover — defensive only
            log.warning("Redis client init failed: %s", exc)
            _redis_client = None
    return _redis_client


def _cache_key(service: str, version: str) -> str:
    return f"nvd:{service.lower()}:{version.lower()}"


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


async def _cache_get(key: str) -> list[dict[str, Any]] | None:
    redis = _get_redis()
    if redis is None:
        return None
    try:
        raw = await redis.get(key)
    except Exception as exc:
        log.warning("Redis GET failed (%s): %s", key, exc)
        return None
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, list):
        return None
    result: list[dict[str, Any]] = [item for item in data if isinstance(item, dict)]
    for item in result:
        sev = item.get("severity")
        if isinstance(sev, str):
            try:
                item["severity"] = Severity[sev]
            except KeyError:
                item["severity"] = Severity.NONE
    return result


async def _cache_set(key: str, value: list[dict[str, Any]]) -> None:
    redis = _get_redis()
    if redis is None:
        return
    serializable = [
        {**v, "severity": v["severity"].value if hasattr(v.get("severity"), "value") else v.get("severity")}
        for v in value
    ]
    try:
        await redis.setex(key, settings.cve_cache_ttl_seconds, json.dumps(serializable))
    except Exception as exc:
        log.warning("Redis SETEX failed (%s): %s", key, exc)


async def _fetch_nvd_with_retry(
    params: dict[str, str | int],
    headers: dict[str, str],
) -> httpx.Response | None:
    """Query NVD with exponential backoff on rate limit (429) and transient errors.

    Returns None after max retries or on non-retryable errors.
    """
    async with httpx.AsyncClient(timeout=_NVD_TIMEOUT_SECONDS) as client:
        for attempt in range(_NVD_MAX_RETRIES):
            try:
                resp = await client.get(
                    settings.nvd_api_url, params=params, headers=headers
                )
            except (httpx.TimeoutException, httpx.ConnectError) as exc:
                log.warning(
                    "NVD request failed (attempt %d/%d): %s",
                    attempt + 1,
                    _NVD_MAX_RETRIES,
                    exc,
                )
                if attempt < _NVD_MAX_RETRIES - 1:
                    await asyncio.sleep(_NVD_BACKOFF_SECONDS * (2**attempt))
                    continue
                return None
            except httpx.HTTPError as exc:
                log.warning("NVD HTTP error (non-retryable): %s", exc)
                return None

            if resp.status_code == 429 and attempt < _NVD_MAX_RETRIES - 1:
                log.info(
                    "NVD rate limit hit (attempt %d/%d), backing off",
                    attempt + 1,
                    _NVD_MAX_RETRIES,
                )
                await asyncio.sleep(_NVD_BACKOFF_SECONDS * (2**attempt))
                continue

            try:
                resp.raise_for_status()
            except httpx.HTTPStatusError as exc:
                log.warning("NVD returned %d: %s", resp.status_code, exc)
                return None

            return resp
    return None


async def query_nvd(service: str, version: str) -> list[dict[str, Any]]:
    if not service or not version:
        return []

    key = _cache_key(service, version)
    cached = await _cache_get(key)
    if cached is not None:
        return cached

    keyword = f"{service} {version}"
    params: dict[str, str | int] = {
        "keywordSearch": keyword,
        "resultsPerPage": 5,
    }
    headers = {}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key

    resp = await _fetch_nvd_with_retry(params, headers)
    if resp is None:
        return []

    try:
        data = resp.json()
    except (ValueError, json.JSONDecodeError) as exc:
        log.warning("NVD response not valid JSON for %r: %s", keyword, exc)
        return []

    results: list[dict[str, Any]] = []

    for vuln in data.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")
        desc   = next(
            (d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"),
            "",
        )
        metrics = cve.get("metrics", {})
        score   = 0.0
        for key_m in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key_m in metrics and metrics[key_m]:
                score = metrics[key_m][0]["cvssData"]["baseScore"]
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

    await _cache_set(key, results)
    return results


_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_EPSS_URL = "https://api.first.org/data/v1/epss"
_KEV_CACHE_KEY = "enrichment:kev_ids"
_KEV_CACHE_TTL = 86400  # 24h


async def _fetch_kev_ids() -> set[str]:
    redis = _get_redis()
    if redis:
        try:
            raw = await redis.get(_KEV_CACHE_KEY)
            if raw:
                return set(json.loads(raw))
        except Exception:
            pass

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(_KEV_URL)
            resp.raise_for_status()
            data = resp.json()
            ids = {v["cveID"] for v in data.get("vulnerabilities", [])}
    except Exception as exc:
        log.warning("KEV fetch failed: %s", exc)
        return set()

    if redis:
        try:
            await redis.setex(_KEV_CACHE_KEY, _KEV_CACHE_TTL, json.dumps(list(ids)))
        except Exception:
            pass
    return ids


async def _fetch_epss_scores(cve_ids: list[str]) -> dict[str, float]:
    if not cve_ids:
        return {}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(_EPSS_URL, params={"cve": ",".join(cve_ids)})
            resp.raise_for_status()
            data = resp.json()
            return {
                row["cve"]: float(row["epss"])
                for row in data.get("data", [])
            }
    except Exception as exc:
        log.warning("EPSS fetch failed: %s", exc)
        return {}


async def enrich_with_epss_kev(ports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    all_cve_ids = [
        cve["cve_id"]
        for port in ports
        for cve in port.get("vulnerabilities", [])
        if cve.get("cve_id")
    ]
    if not all_cve_ids:
        return ports

    kev_ids, epss_scores = await asyncio.gather(
        _fetch_kev_ids(),
        _fetch_epss_scores(all_cve_ids),
    )

    for port in ports:
        for cve in port.get("vulnerabilities", []):
            cid = cve.get("cve_id", "")
            cve["epss_score"] = epss_scores.get(cid)
            cve["is_kev"] = cid in kev_ids
    return ports


async def enrich_with_cves(ports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for port in ports:
        cves = await query_nvd(port.get("service", ""), port.get("version", ""))
        port["vulnerabilities"] = cves
    ports = await enrich_with_epss_kev(ports)
    return ports
