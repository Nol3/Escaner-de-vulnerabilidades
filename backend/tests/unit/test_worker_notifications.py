from __future__ import annotations

import smtplib
from email.message import EmailMessage
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

import app.workers.tasks as tasks
from app.db.models.scan import Severity


def test_filter_new_critical_cves_handles_strings_and_enums() -> None:
    ports = [
        {
            "vulnerabilities": [
                {
                    "cve_id": "CVE-STR",
                    "severity": "CRITICAL",
                    "cvss_score": 9.8,
                    "description": "string severity",
                },
                {
                    "cve_id": "CVE-ENUM",
                    "severity": Severity.CRITICAL,
                    "cvss_score": 9.0,
                    "description": "enum severity",
                },
                {
                    "cve_id": "CVE-HIGH",
                    "severity": Severity.HIGH,
                    "cvss_score": 8.0,
                    "description": "not critical",
                },
                {
                    "cve_id": "CVE-OLD",
                    "severity": "CRITICAL",
                    "cvss_score": 9.1,
                    "description": "already known",
                },
            ]
        }
    ]
    filtered = tasks._filter_new_critical_cves(ports, {"CVE-OLD"})
    assert [cve["cve_id"] for cve in filtered] == ["CVE-STR", "CVE-ENUM"]


@pytest.mark.asyncio
async def test_notify_new_critical_returns_when_nothing_new(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    async def fake_email(*_args: Any, **_kwargs: Any) -> None:
        nonlocal called
        called = True

    monkeypatch.setattr(tasks, "_send_email_alert", fake_email)
    await tasks._notify_new_critical(
        [
            {
                "vulnerabilities": [
                    {
                        "cve_id": "CVE-1",
                        "severity": "HIGH",
                        "cvss_score": 5.0,
                        "description": "low",
                    }
                ]
            }
        ],
        "10.0.0.1",
        set(),
    )
    assert called is False


@pytest.mark.asyncio
async def test_notify_new_critical_posts_to_discord(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: dict[str, Any] = {}

    class FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> "FakeClient":
            return self

        async def __aexit__(self, *_args: Any) -> bool:
            return False

        async def post(self, url: str, json: dict[str, Any]) -> Any:
            sent["url"] = url
            sent["json"] = json
            return SimpleNamespace(status_code=204)

    monkeypatch.setattr(tasks.settings, "discord_webhook_url", "https://discord.test/hook")
    monkeypatch.setattr(tasks.settings, "smtp_host", "")
    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)

    await tasks._notify_new_critical(
        [
            {
                "vulnerabilities": [
                    {
                        "cve_id": "CVE-2026-9999",
                        "severity": "CRITICAL",
                        "cvss_score": 9.8,
                        "description": "remote code execution",
                    }
                ]
            }
        ],
        "10.0.0.5",
        set(),
    )
    assert sent["url"] == "https://discord.test/hook"
    assert "CVE-2026-9999" in sent["json"]["content"]


@pytest.mark.asyncio
async def test_send_email_alert_builds_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: dict[str, EmailMessage] = {}

    def fake_send(msg: EmailMessage) -> None:
        sent["msg"] = msg

    monkeypatch.setattr(tasks.settings, "smtp_host", "smtp.test")
    monkeypatch.setattr(tasks.settings, "smtp_user", "from@test")
    monkeypatch.setattr(tasks.settings, "alert_email_to", "to@test")
    monkeypatch.setattr(tasks.settings, "smtp_password", "secret")
    monkeypatch.setattr(tasks, "_smtp_send", fake_send)

    await tasks._send_email_alert("body text", "10.0.0.9")
    msg = sent["msg"]
    assert msg["Subject"] == "[VulnScanner] CRITICAL findings on 10.0.0.9"
    assert msg["From"] == "from@test"
    assert msg["To"] == "to@test"


def test_smtp_send_uses_starttls_and_login(monkeypatch: pytest.MonkeyPatch) -> None:
    commands: list[Any] = []

    class FakeSMTP:
        def __init__(self, host: str, port: int) -> None:
            commands.append(("connect", host, port))

        def __enter__(self) -> "FakeSMTP":
            return self

        def __exit__(self, *_args: Any) -> bool:
            return False

        def starttls(self) -> None:
            commands.append("starttls")

        def login(self, user: str, password: str) -> None:
            commands.append(("login", user, password))

        def send_message(self, msg: EmailMessage) -> None:
            commands.append(("send", msg["Subject"]))

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(tasks.settings, "smtp_host", "smtp.test")
    monkeypatch.setattr(tasks.settings, "smtp_port", 587)
    monkeypatch.setattr(tasks.settings, "smtp_user", "user@test")
    monkeypatch.setattr(tasks.settings, "smtp_password", "pw")

    msg = EmailMessage()
    msg["Subject"] = "hello"
    tasks._smtp_send(msg)

    assert commands[0] == ("connect", "smtp.test", 587)
    assert "starttls" in commands
    assert ("login", "user@test", "pw") in commands
    assert ("send", "hello") in commands
