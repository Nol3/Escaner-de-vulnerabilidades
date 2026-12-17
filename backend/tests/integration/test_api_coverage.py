from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pyotp
import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password
from app.db.models.scan import UserRole
from app.repositories.scan_repo import AssetRepository, ScanRepository
from app.repositories.user_repo import UserRepository


@pytest.mark.asyncio
async def test_health_metrics_and_assets_full_flow(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert (await client.get("/health")).status_code == 200
    assert (await client.get("/health/live")).status_code == 200
    ready = await client.get("/health/ready")
    assert ready.status_code in (200, 503)
    metrics = await client.get("/metrics")
    assert metrics.status_code == 200
    assert "http_request_duration" in metrics.text or "scans_total" in metrics.text

    # Assets CRUD + validation
    assert (
        await client.post("/api/v1/scans/assets", json={"subnet": "8.8.8.8/33"})
    ).status_code == 422
    created = await client.post(
        "/api/v1/scans/assets",
        json={"subnet": "10.231.0.0/24", "label": "coverage-asset"},
    )
    assert created.status_code == 201, created.text
    asset_id = created.json()["data"]["id"]
    dup = await client.post(
        "/api/v1/scans/assets",
        json={"subnet": "10.231.0.0/24", "label": "dup"},
    )
    assert dup.status_code == 409
    listed = await client.get(
        "/api/v1/scans/assets", params={"q": "10.231", "label": "coverage-asset"}
    )
    assert listed.status_code == 200
    all_assets = await client.get("/api/v1/scans/assets")
    assert all_assets.status_code == 200
    assert any(a["id"] == asset_id for a in all_assets.json()["data"])
    fetched = await client.get(f"/api/v1/scans/assets/{asset_id}")
    assert fetched.status_code == 200
    assert fetched.json()["data"]["subnet"] == "10.231.0.0/24"
    assert (await client.get("/api/v1/scans/assets/987654")).status_code == 404
    assert (
        await client.get("/api/v1/scans/assets/987654/scans")
    ).status_code == 404
    asset_scans = await client.get(f"/api/v1/scans/assets/{asset_id}/scans")
    assert asset_scans.status_code == 200
    assert asset_scans.json()["data"] == []

    # Bulk import: 1 created, invalid + duplicate reported, not 500.
    csv_body = (
        "subnet,label\n"
        "10.232.0.0/24,bulk-ok\n"
        "not-a-cidr,bad-row\n"
        "10.231.0.0/24,dup-row\n"
        "10.232.1.0/24,second-ok\n"
    )
    bulk = await client.post(
        "/api/v1/scans/assets/bulk",
        files={"file": ("assets.csv", csv_body.encode(), "text/csv")},
    )
    assert bulk.status_code == 200, bulk.text
    data = bulk.json()["data"]
    assert data["total_rows"] == 4
    assert len(data["created"]) == 2
    assert len(data["errors"]) == 2
    bad_csv = await client.post(
        "/api/v1/scans/assets/bulk",
        files={"file": ("bad.csv", b"foo,bar\n1,2\n", "text/csv")},
    )
    assert bad_csv.status_code == 422
    big = b"subnet,label\n10.233.9.0/24," + b"x" * 1_048_600
    too_big = await client.post(
        "/api/v1/scans/assets/bulk",
        files={"file": ("big.csv", big, "text/csv")},
    )
    assert too_big.status_code == 413

    # Discovery (fake network probe) — create, then already existing.
    async def fake_discover(network: str) -> list[str]:
        if network == "bad":
            raise ValueError("bad network")
        return ["10.233.0.5", "10.233.0.6"]

    monkeypatch.setattr(
        "app.services.discover_service.discover_hosts", fake_discover
    )
    first = await client.post(
        "/api/v1/scans/assets/discover", params={"network": "10.233.0.0/24"}
    )
    assert first.status_code == 200, first.text
    assert first.json()["data"]["total_discovered"] == 2
    assert len(first.json()["data"]["created"]) == 2
    second = await client.post(
        "/api/v1/scans/assets/discover", params={"network": "10.233.0.0/24"}
    )
    assert second.status_code == 200
    assert len(second.json()["data"]["existing"]) == 2
    bad_net = await client.post(
        "/api/v1/scans/assets/discover", params={"network": "bad"}
    )
    assert bad_net.status_code == 422

    # Tags: create, duplicate, assign, filter, remove, delete + 404s.
    tag_name = f"coverage-{uuid4().hex[:8]}"
    tag = await client.post("/api/v1/tags", json={"name": tag_name, "color": "#123456"})
    assert tag.status_code == 201, tag.text
    tag_id = tag.json()["data"]["id"]
    assert (
        await client.post("/api/v1/tags", json={"name": tag_name})
    ).status_code == 409
    tags = await client.get("/api/v1/tags")
    assert tags.status_code == 200
    assert any(t["id"] == tag_id for t in tags.json()["data"])
    assert (
        await client.post("/api/v1/tags", json={"name": f"x-{uuid4().hex[:6]}"})
    ).status_code == 201
    add_bad_asset = await client.post(
        "/api/v1/assets/987654/tags", json={"tag_id": tag_id}
    )
    assert add_bad_asset.status_code == 404
    add_bad_tag = await client.post(
        f"/api/v1/assets/{asset_id}/tags", json={"tag_id": 987654}
    )
    assert add_bad_tag.status_code == 404
    added = await client.post(
        f"/api/v1/assets/{asset_id}/tags", json={"tag_id": tag_id}
    )
    assert added.status_code == 200
    assert any(t["name"] == tag_name for t in added.json()["data"])
    filtered = await client.get(
        "/api/v1/scans/assets", params={"tags": tag_name}
    )
    assert filtered.status_code == 200
    assert [a["id"] for a in filtered.json()["data"]] == [asset_id]
    assert (
        await client.delete(f"/api/v1/assets/{asset_id}/tags/{tag_id}")
    ).status_code == 204
    assert (
        await client.delete(f"/api/v1/assets/{asset_id}/tags/{tag_id}")
    ).status_code == 404
    assert (await client.delete(f"/api/v1/tags/{tag_id}")).status_code == 204
    assert (await client.delete(f"/api/v1/tags/{tag_id}")).status_code == 404

    assert (await client.delete(f"/api/v1/scans/assets/{asset_id}")).status_code == 204
    assert (await client.delete(f"/api/v1/scans/assets/{asset_id}")).status_code == 404
    # Soft-deleted subnet must not block recreating an active asset with it.
    recreated = await client.post(
        "/api/v1/scans/assets",
        json={"subnet": "10.231.0.0/24", "label": "coverage-asset-recreated"},
    )
    assert recreated.status_code == 201, recreated.text
    assert recreated.json()["data"]["id"] != asset_id


@pytest.mark.asyncio
async def test_schedules_full_flow(client: AsyncClient) -> None:
    asset = await client.post(
        "/api/v1/scans/assets",
        json={"subnet": "10.240.0.0/24", "label": "sched-asset"},
    )
    assert asset.status_code == 201, asset.text
    asset_id = asset.json()["data"]["id"]

    assert (
        await client.post(
            "/api/v1/schedules",
            json={
                "asset_id": 987654,
                "target_ip": "10.240.0.5",
                "interval_hours": 24,
            },
        )
    ).status_code == 404
    assert (
        await client.post(
            "/api/v1/schedules",
            json={
                "asset_id": asset_id,
                "target_ip": "10.241.0.5",
                "interval_hours": 24,
            },
        )
    ).status_code == 422
    assert (
        await client.post(
            "/api/v1/schedules",
            json={
                "asset_id": asset_id,
                "target_ip": "10.240.0.5",
                "interval_hours": 24,
                "first_run_at": "2026-01-01T00:00:00",
            },
        )
    ).status_code == 422
    created = await client.post(
        "/api/v1/schedules",
        json={
            "asset_id": asset_id,
            "target_ip": "10.240.0.5",
            "interval_hours": 24,
            "port_start": 80,
            "port_end": 443,
        },
    )
    assert created.status_code == 201, created.text
    sched_id = created.json()["data"]["id"]
    assert (await client.get("/api/v1/schedules")).status_code == 200
    listing = await client.get("/api/v1/schedules", params={"active_only": "true"})
    assert listing.status_code == 200
    assert any(s["id"] == sched_id for s in listing.json()["data"])
    one = await client.get(f"/api/v1/schedules/{sched_id}")
    assert one.status_code == 200
    toggled = await client.put(f"/api/v1/schedules/{sched_id}/toggle")
    assert toggled.status_code == 200
    assert toggled.json()["data"]["is_active"] is False
    assert (await client.get("/api/v1/schedules/987654")).status_code == 404
    assert (await client.put("/api/v1/schedules/987654/toggle")).status_code == 404
    assert (await client.delete(f"/api/v1/schedules/{sched_id}")).status_code == 204
    assert (await client.delete(f"/api/v1/schedules/{sched_id}")).status_code == 404


@pytest.mark.asyncio
async def test_users_apikeys_audit_flow(client: AsyncClient) -> None:
    username = f"user-{uuid4().hex[:8]}"
    created = await client.post(
        "/api/v1/users",
        json={"username": username, "password": "password-12345", "role": "viewer"},
    )
    assert created.status_code == 201, created.text
    user_id = created.json()["data"]["id"]
    assert created.json()["data"]["role"] == "viewer"
    assert (
        await client.post(
            "/api/v1/users",
            json={"username": username, "password": "password-12345"},
        )
    ).status_code == 409
    assert (
        await client.post(
            "/api/v1/users",
            json={"username": f"short-{uuid4().hex[:6]}", "password": "short"},
        )
    ).status_code == 422
    assert (await client.get("/api/v1/users")).status_code == 200
    updated = await client.put(
        f"/api/v1/users/{user_id}/role", json={"role": "operator"}
    )
    assert updated.status_code == 200
    assert updated.json()["data"]["role"] == "operator"
    assert (
        await client.put("/api/v1/users/987654/role", json={"role": "admin"})
    ).status_code == 404
    assert (await client.delete(f"/api/v1/users/{user_id}")).status_code == 204
    assert (await client.delete(f"/api/v1/users/{user_id}")).status_code == 204
    assert (await client.delete("/api/v1/users/987654")).status_code == 404

    # API keys (list, create with expiry, revoke + 404)
    key = await client.post(
        "/api/v1/api-keys",
        json={
            "name": "coverage-key",
            "expires_at": (
                datetime.now(timezone.utc) + timedelta(days=2)
            ).isoformat(),
        },
    )
    assert key.status_code == 201, key.text
    key_id = key.json()["data"]["id"]
    assert key.json()["data"]["key"].startswith("vsk_")
    keys = await client.get("/api/v1/api-keys")
    assert keys.status_code == 200
    assert any(k["id"] == key_id for k in keys.json()["data"])
    assert (await client.delete(f"/api/v1/api-keys/{key_id}")).status_code == 204
    assert (await client.delete("/api/v1/api-keys/987654")).status_code == 404

    # Audit logs (asset + tag creations from this test? create one here).
    asset = await client.post(
        "/api/v1/scans/assets",
        json={"subnet": "10.242.0.0/24", "label": "audit-asset"},
    )
    asset_id = asset.json()["data"]["id"]
    audit = await client.get("/api/v1/audit", params={"limit": 20})
    assert audit.status_code == 200
    assert len(audit.json()["data"]) >= 1
    by_resource = await client.get(f"/api/v1/audit/asset/{asset_id}")
    assert by_resource.status_code == 200
    assert any(e["resource_id"] == str(asset_id) for e in by_resource.json()["data"])


@pytest.mark.asyncio
async def test_scans_reports_diff_and_cancel(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    asset = await AssetRepository(db_session).create("10.251.0.0/24", "scans-cov")
    repo = ScanRepository(db_session)

    async def make_done(target: str, cve: str) -> int:
        scan = await repo.create(asset.id, target)
        await repo.save_results(
            scan.id,
            '{"ports": []}',
            [
                {
                    "port": 80,
                    "state": "open",
                    "service": "http",
                    "version": "nginx 1.24",
                    "banner": "HTTP/1.1 200 OK",
                    "vulnerabilities": [
                        {
                            "cve_id": cve,
                            "cvss_score": 9.1,
                            "severity": "CRITICAL",
                            "description": "coverage test cve",
                            "published_date": "2026-01-01",
                            "epss_score": 0.82,
                            "is_kev": True,
                            "matched_by": "cpe",
                            "confidence": 0.95,
                            "priority": 96,
                        }
                    ],
                }
            ],
            duration_ms=25,
        )
        return scan.id

    scan_a = await make_done("10.251.0.5", "CVE-2026-1111")
    scan_b = await make_done("10.251.0.6", "CVE-2026-2222")

    listed = await client.get("/api/v1/scans", params={"status": "done"})
    assert listed.status_code == 200
    ids = [s["id"] for s in listed.json()["data"]]
    assert scan_a in ids and scan_b in ids
    bad_status = await client.get("/api/v1/scans", params={"status": "bogus"})
    assert bad_status.status_code in (400, 422)
    assert (
        await client.get("/api/v1/scans", params={"limit": 0})
    ).status_code == 422

    one = await client.get(f"/api/v1/scans/{scan_a}")
    assert one.status_code == 200
    assert one.json()["data"]["ports"][0]["port"] == 80
    vuln_row = one.json()["data"]["ports"][0]["vulnerabilities"][0]
    assert vuln_row["matched_by"] == "cpe"
    assert vuln_row["confidence"] == 0.95
    assert vuln_row["priority"] == 96
    assert "KEV CISA" in vuln_row["priority_reason"]
    assert "EPSS 82.0%" in vuln_row["priority_reason"]
    assert (await client.get("/api/v1/scans/987654")).status_code == 404

    stats = await client.get("/api/v1/scans/dashboard/stats")
    assert stats.status_code == 200
    assert "scans_by_status" in stats.json()["data"]
    assert stats.json()["data"]["scans_by_status"]["done"] >= 2

    diff = await client.get(f"/api/v1/scans/{scan_a}/diff/{scan_b}")
    assert diff.status_code == 200, diff.text
    diff_data = diff.json()["data"]
    assert [v["cve_id"] for v in diff_data["new_vulnerabilities"]] == ["CVE-2026-2222"]
    assert [v["cve_id"] for v in diff_data["resolved_vulnerabilities"]] == [
        "CVE-2026-1111"
    ]
    assert (
        await client.get(f"/api/v1/scans/{scan_a}/diff/987654")
    ).status_code == 404

    # Reports
    import app.api.v1.endpoints.reports as reports_mod

    monkeypatch.setattr(reports_mod, "generate_pdf", lambda scan: b"%PDF-1.4\n")
    pdf = await client.get(f"/api/v1/reports/{scan_a}/pdf")
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    csv_resp = await client.get(f"/api/v1/reports/{scan_a}/csv")
    assert csv_resp.status_code == 200
    assert csv_resp.headers["content-type"].startswith("text/csv")
    generic = await client.get(
        f"/api/v1/reports/{scan_a}", params={"format": "csv"}
    )
    assert generic.status_code == 200
    assert (
        await client.get(f"/api/v1/reports/{scan_a}", params={"format": "xml"})
    ).status_code == 400
    assert (await client.get("/api/v1/reports/987654/csv")).status_code == 404

    # Cancellation: pending -> 204, done -> 409.
    pending = await repo.create(asset.id, "10.251.0.7")
    assert (await client.get(f"/api/v1/reports/{pending.id}/pdf")).status_code == 409
    assert (await client.delete(f"/api/v1/scans/{pending.id}")).status_code == 204
    assert (await client.delete(f"/api/v1/scans/{pending.id}")).status_code == 409
    assert (await client.delete(f"/api/v1/scans/{scan_a}")).status_code == 409
    assert (await client.delete("/api/v1/scans/987654")).status_code == 404


@pytest.mark.asyncio
async def test_totp_enable_login_backup_disable(
    anon_client: AsyncClient, db_session: AsyncSession
) -> None:
    username = f"mfa-{uuid4().hex[:8]}"
    password = "mfa-password-12345"
    await UserRepository(db_session).create(
        username, hash_password(password), UserRole.OPERATOR
    )
    login = await anon_client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    assert login.status_code == 200, login.text
    token = login.json()["data"]["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    bad_pw = await anon_client.post(
        "/api/v1/auth/totp/setup", headers=headers, json={"password": "nope-nope-123"}
    )
    assert bad_pw.status_code == 401
    setup = await anon_client.post(
        "/api/v1/auth/totp/setup", headers=headers, json={"password": password}
    )
    assert setup.status_code == 200, setup.text
    secret = setup.json()["data"]["secret"]
    codes = setup.json()["data"]["backup_codes"]
    assert len(codes) == 8

    code = pyotp.TOTP(secret).now()
    verified = await anon_client.post(
        "/api/v1/auth/totp/verify", headers=headers, json={"code": code}
    )
    assert verified.status_code == 200, verified.text
    bad_code = await anon_client.post(
        "/api/v1/auth/totp/verify", headers=headers, json={"code": "000000"}
    )
    assert bad_code.status_code in (400, 401)

    login_totp = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password, "totp_code": code},
    )
    assert login_totp.status_code == 200, login_totp.text
    login_backup = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password, "backup_code": codes[0]},
    )
    assert login_backup.status_code == 200, login_backup.text
    login_reuse = await anon_client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password, "backup_code": codes[0]},
    )
    assert login_reuse.status_code == 401

    new_code = pyotp.TOTP(secret).now()
    disabled = await anon_client.post(
        "/api/v1/auth/totp/disable", headers=headers, json={"code": new_code}
    )
    assert disabled.status_code == 200, disabled.text
    assert (
        await anon_client.post(
            "/api/v1/auth/totp/backup", json={"code": "x"}
        )
    ).status_code == 400
