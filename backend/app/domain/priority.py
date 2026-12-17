from __future__ import annotations

import re

# Minimal curated map of common service names/banners to NVD CPE product names.
# CPE-first matching is deterministic: only when this map yields a product AND
# the scanner extracted a version do we query NVD's virtualMatchString API.
SERVICE_PRODUCT_MAP: dict[str, str] = {
    "apache": "apache_http_server",
    "httpd": "apache_http_server",
    "nginx": "nginx",
    "openssh": "openssh",
    "ssh": "openssh",
    "redis": "redis",
    "mysql": "mysql",
    "mariadb": "mariadb",
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "tomcat": "apache_tomcat",
    "exim": "exim",
    "vsftpd": "vsftpd",
    "samba": "samba",
    "smb": "samba",
    "iis": "internet_information_services",
    "lighttpd": "lighttpd",
    "dovecot": "dovecot",
    "openssl": "openssl",
    "php": "php",
}

MATCH_CONFIDENCE: dict[str, float] = {
    "cpe": 0.95,
    "keyword": 0.55,
}

_HTTP_PROTOCOL_VERSION = re.compile(r"^\d+(?:\.\d+)?$")


def normalize_evidence(service: str, version: str) -> tuple[str, str]:
    """Normalize scanner evidence before CPE/keyword lookup.

    Old/plain HTTP banners may expose the protocol version ("HTTP/1.1") as
    the version; that is not a product version and must not be sent to NVD as
    a keyword query (it produces unrelated legacy CVEs).
    """
    svc = (service or "").strip().lower()
    ver = (version or "").strip()
    if svc == "httpd":
        svc = "apache"
    if svc in {"http", "https"} and _HTTP_PROTOCOL_VERSION.fullmatch(ver):
        ver = ""
    return svc, ver


def product_for_service(service: str) -> str | None:
    return SERVICE_PRODUCT_MAP.get(service.strip().lower())


def match_confidence(matched_by: str) -> float:
    return MATCH_CONFIDENCE.get(matched_by, 0.35)


def compute_priority(
    cvss_score: float,
    epss_score: float | None,
    is_kev: bool,
    confidence: float,
) -> int:
    """Return an explainable 0-100 priority score.

    Weights: CVSS 50, EPSS 20, CISA KEV 25, match confidence 5.
    """
    cvss = max(0.0, min(float(cvss_score or 0.0), 10.0))
    epss = max(0.0, min(float(epss_score or 0.0), 1.0))
    conf = max(0.0, min(float(confidence or 0.0), 1.0))
    score = cvss * 5.0 + epss * 20.0 + (25.0 if is_kev else 0.0) + conf * 5.0
    return int(round(max(0.0, min(score, 100.0))))


def describe_priority(
    cvss_score: float,
    epss_score: float | None,
    is_kev: bool,
    matched_by: str,
    confidence: float,
) -> str:
    epss = (
        "EPSS sin dato"
        if epss_score is None
        else f"EPSS {epss_score * 100:.1f}%"
    )
    match = "CPE" if matched_by == "cpe" else "palabra clave"
    kev = "KEV CISA" if is_kev else "no KEV"
    return (
        f"CVSS {cvss_score:.1f} · {epss} · {kev} · "
        f"match {match} {confidence * 100:.0f}%"
    )
