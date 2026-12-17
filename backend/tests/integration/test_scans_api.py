from __future__ import annotations

import pytest
from httpx import AsyncClient
from unittest.mock import AsyncMock, patch


@pytest.mark.asyncio
async def test_health(client: AsyncClient):
    resp = await client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


@pytest.mark.asyncio
async def test_create_asset(client: AsyncClient):
    resp = await client.post(
        "/api/v1/scans/assets",
        json={"subnet": "10.99.0.0/24", "label": "integration-test"},
    )
    assert resp.status_code == 201
    data = resp.json()["data"]
    assert data["subnet"] == "10.99.0.0/24"
    assert data["label"] == "integration-test"
    assert "id" in data


@pytest.mark.asyncio
async def test_list_assets(client: AsyncClient):
    await client.post(
        "/api/v1/scans/assets",
        json={"subnet": "10.100.0.0/24", "label": "list-test"},
    )
    resp = await client.get("/api/v1/scans/assets")
    assert resp.status_code == 200
    subnets = [a["subnet"] for a in resp.json()["data"]]
    assert "10.100.0.0/24" in subnets


@pytest.mark.asyncio
async def test_trigger_scan_returns_202(client: AsyncClient):
    asset_resp = await client.post(
        "/api/v1/scans/assets",
        json={"subnet": "10.101.0.0/24", "label": "scan-test"},
    )
    asset_id = asset_resp.json()["data"]["id"]

    with patch(
        "app.workers.tasks.run_scan_task.delay",
        return_value=AsyncMock(id="mock-task-id"),
    ):
        resp = await client.post(
            f"/api/v1/scans/assets/{asset_id}/scan",
            json={"target_ip": "10.101.0.1", "port_start": 1, "port_end": 100},
        )

    assert resp.status_code == 202
    data = resp.json()["data"]
    assert data["target_ip"] == "10.101.0.1"
    assert data["status"] in ("pending", "running", "done")


@pytest.mark.asyncio
async def test_get_scan_not_found(client: AsyncClient):
    resp = await client.get("/api/v1/scans/99999")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_risk_summary_returns_expected_keys(client: AsyncClient):
    resp = await client.get("/api/v1/scans/dashboard/risk")
    assert resp.status_code == 200
    data = resp.json()["data"]
    for key in ("total_assets", "total_scans", "open_ports", "critical", "high", "medium", "low"):
        assert key in data
