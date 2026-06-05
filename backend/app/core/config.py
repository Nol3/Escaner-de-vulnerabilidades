from __future__ import annotations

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
    # Plaintext is legacy / fallback. Prefer admin_password_hash.
    admin_password: str = ""
    # bcrypt hash — generate: python -m app.cli.hash_password <password>
    admin_password_hash: str = ""

    # CORS — JSON list in .env: ALLOWED_ORIGINS=["http://localhost:3000"]
    allowed_origins: list[str] = ["http://localhost:3000"]

    # Scan execution
    scan_timeout_seconds: int = 300
    stale_scan_minutes: int = 10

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


settings = Settings()  # type: ignore[call-arg]
