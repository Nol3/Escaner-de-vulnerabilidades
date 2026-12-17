from __future__ import annotations

import ipaddress

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # App
    app_name: str = "Vuln Scanner API"
    debug: bool = False
    secret_key: str
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7

    # Admin credentials
    admin_username: str = "admin"
    # Plaintext is legacy / local-dev fallback. Prefer admin_password_hash.
    admin_password: str = ""
    # bcrypt hash — generate: python -m app.cli.hash_password <password>
    admin_password_hash: str = ""

    # Cookies. Set COOKIE_SECURE=true behind HTTPS (prod compose does).
    cookie_secure: bool = False

    # CORS — JSON list in .env: ALLOWED_ORIGINS=["http://localhost:3000"]
    allowed_origins: list[str] = ["http://localhost:3000"]
    login_rate_limit: str = "5/minute"

    # Target policy. Private ranges are the scanner's main use case, but the
    # deployment must opt in explicitly via ALLOW_PRIVATE_TARGETS.
    allow_private_targets: bool = True
    allow_special_targets: bool = False
    scan_allowed_cidrs: list[str] = []

    # Scan execution
    scan_timeout_seconds: int = 300
    stale_scan_minutes: int = 10

    # Rate limiting. memory:// works per process; prod compose sets Redis.
    rate_limit_storage_uri: str = "memory://"

    # Database
    database_url: str  # postgresql+asyncpg://...

    # Redis / Celery
    redis_url: str = "redis://redis:6379/0"
    celery_broker_url: str = "redis://redis:6379/1"
    celery_result_backend: str = "redis://redis:6379/2"

    # NVD API
    nvd_api_key: str = ""
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    cve_cache_ttl_seconds: int = 86400

    # Notifications
    discord_webhook_url: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    alert_email_to: str = ""

    @field_validator("secret_key")
    @classmethod
    def validate_secret_key(cls, value: str) -> str:
        if len(value) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters")
        if value.startswith("change-me"):
            raise ValueError("SECRET_KEY must be replaced with a random value")
        return value

    @field_validator("scan_allowed_cidrs")
    @classmethod
    def validate_scan_allowed_cidrs(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for value in values:
            try:
                normalized.append(str(ipaddress.ip_network(value, strict=False)))
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR in SCAN_ALLOWED_CIDRS: {value!r}") from exc
        return normalized


settings = Settings()
