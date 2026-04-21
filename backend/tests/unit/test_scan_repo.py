from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.scan import ScanStatus
from app.repositories.scan_repo import AssetRepository, ScanRepository


@pytest.mark.asyncio
async def test_create_asset(db_session: AsyncSession):
    repo = AssetRepository(db_session)
    asset = await repo.create("10.0.0.0/24", "test-net")

    assert asset.id is not None
    assert asset.subnet == "10.0.0.0/24"
    assert asset.label == "test-net"


@pytest.mark.asyncio
async def test_get_all_assets_returns_created(db_session: AsyncSession):
    repo = AssetRepository(db_session)
    await repo.create("172.16.0.0/16", "staging")

    assets = await repo.get_all()
    subnets = [a.subnet for a in assets]
    assert "172.16.0.0/16" in subnets


@pytest.mark.asyncio
async def test_get_asset_by_id(db_session: AsyncSession):
    repo = AssetRepository(db_session)
    asset = await repo.create("192.168.2.0/24", "lab")

    found = await repo.get_by_id(asset.id)
    assert found is not None
    assert found.subnet == "192.168.2.0/24"


@pytest.mark.asyncio
async def test_get_asset_nonexistent_returns_none(db_session: AsyncSession):
    repo = AssetRepository(db_session)
    found = await repo.get_by_id(99999)
    assert found is None


@pytest.mark.asyncio
async def test_create_scan(db_session: AsyncSession):
    asset_repo = AssetRepository(db_session)
    asset = await asset_repo.create("10.1.0.0/24", "prod")

    scan_repo = ScanRepository(db_session)
    scan = await scan_repo.create(asset.id, "10.1.0.1")

    assert scan.id is not None
    assert scan.target_ip == "10.1.0.1"
    assert scan.status == ScanStatus.PENDING


@pytest.mark.asyncio
async def test_update_scan_status(db_session: AsyncSession):
    asset_repo = AssetRepository(db_session)
    asset = await asset_repo.create("10.2.0.0/24", "staging2")

    scan_repo = ScanRepository(db_session)
    scan = await scan_repo.create(asset.id, "10.2.0.1")

    await scan_repo.update_status(scan.id, ScanStatus.RUNNING)

    updated = await scan_repo.get_by_id(scan.id)
    assert updated is not None
    assert updated.status == ScanStatus.RUNNING


@pytest.mark.asyncio
async def test_save_scan_results(db_session: AsyncSession):
    asset_repo = AssetRepository(db_session)
    asset = await asset_repo.create("10.3.0.0/24", "dmz")

    scan_repo = ScanRepository(db_session)
    scan = await scan_repo.create(asset.id, "10.3.0.1")

    ports = [
        {"port": 22,  "state": "open", "service": "ssh",  "version": "OpenSSH_8.9", "banner": "SSH-2.0"},
        {"port": 443, "state": "open", "service": "https", "version": "",            "banner": ""},
    ]
    await scan_repo.save_results(scan.id, '{"ports":[]}', ports, duration_ms=512)

    result = await scan_repo.get_by_id(scan.id)
    assert result is not None
    assert result.status == ScanStatus.DONE
    assert result.duration_ms == 512
    assert len(result.ports) == 2
    assert result.ports[0].port == 22
