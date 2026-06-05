from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram, Info

APP_INFO = Info("vulnerability_scanner", "Application metadata")
APP_INFO.info({"version": "0.1.0"})

scans_total = Counter(
    "vulnerability_scanner_scans_total",
    "Total scans triggered",
    ["status"],  # pending | done | failed
)

active_scans = Gauge(
    "vulnerability_scanner_active_scans",
    "Scans currently in RUNNING or PENDING state",
)

cves_found_total = Counter(
    "vulnerability_scanner_cves_found_total",
    "Total CVEs found across all scans",
    ["severity"],  # CRITICAL | HIGH | MEDIUM | LOW
)

assets_total = Gauge(
    "vulnerability_scanner_assets_total",
    "Total non-deleted assets registered",
)

http_request_duration = Histogram(
    "vulnerability_scanner_http_request_duration_seconds",
    "HTTP request duration",
    ["method", "path", "status_code"],
    buckets=[0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0],
)
