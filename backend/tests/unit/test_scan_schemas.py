from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.schemas.scan import ScanCreate


def test_forbid_loopback_ip():
    """127.0.0.1 is loopback — must reject."""
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="127.0.0.1")
    assert "loopback/link-local/multicast/reserved" in str(exc.value)


def test_forbid_link_local_ip():
    """169.254.1.1 is link-local — must reject."""
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="169.254.1.1")
    assert "loopback/link-local/multicast/reserved" in str(exc.value)


def test_forbid_multicast_ip():
    """224.0.0.1 is multicast — must reject."""
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="224.0.0.1")
    assert "loopback/link-local/multicast/reserved" in str(exc.value)


def test_forbid_private_10_network():
    """10.0.0.1 is private RFC1918 — must reject."""
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="10.0.0.1")
    assert "private network" in str(exc.value)


def test_forbid_private_172_network():
    """172.16.0.1 is private RFC1918 — must reject."""
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="172.16.0.1")
    assert "private network" in str(exc.value)


def test_forbid_private_192_network():
    """192.168.1.1 is private RFC1918 — must reject."""
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="192.168.1.1")
    assert "private network" in str(exc.value)


def test_accept_public_ip():
    """8.8.8.8 (Google DNS) is public — must accept."""
    scan = ScanCreate(target_ip="8.8.8.8")
    assert str(scan.target_ip) == "8.8.8.8"


def test_port_range_validation():
    """port_start > port_end must raise ValueError."""
    with pytest.raises(ValidationError) as exc:
        ScanCreate(target_ip="8.8.8.8", port_start=443, port_end=80)
    assert "port_start must be <=" in str(exc.value)


def test_port_range_valid():
    """port_start=80, port_end=443 is valid."""
    scan = ScanCreate(target_ip="8.8.8.8", port_start=80, port_end=443)
    assert scan.port_start == 80
    assert scan.port_end == 443
