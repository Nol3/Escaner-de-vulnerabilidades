from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.schemas.scan import ScanCreate


def test_forbid_loopback_ip():
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="127.0.0.1")
    assert "loopback/link-local/multicast/reserved" in str(exc.value)


def test_forbid_link_local_ip():
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="169.254.1.1")
    assert "loopback/link-local/multicast/reserved" in str(exc.value)


def test_forbid_multicast_ip():
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="224.0.0.1")
    assert "loopback/link-local/multicast/reserved" in str(exc.value)


def test_accept_private_10_network():
    """Private ranges are allowed; TargetPolicy checks asset CIDR/allowlist."""
    scan = ScanCreate(target_ip="10.0.0.1")
    assert str(scan.target_ip) == "10.0.0.1"


def test_accept_private_192_network():
    scan = ScanCreate(target_ip="192.168.1.1")
    assert str(scan.target_ip) == "192.168.1.1"


def test_accept_public_ip():
    scan = ScanCreate(target_ip="8.8.8.8")
    assert str(scan.target_ip) == "8.8.8.8"


def test_port_range_validation():
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="8.8.8.8", port_start=443, port_end=80)
    assert "port_start must be <=" in str(exc.value)


def test_port_range_valid():
    scan = ScanCreate(target_ip="8.8.8.8", port_start=80, port_end=443)
    assert scan.port_start == 80
    assert scan.port_end == 443


def test_udp_rejected():
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="8.8.8.8", udp=True)
    assert "UDP scanning is not supported" in str(exc.value)
