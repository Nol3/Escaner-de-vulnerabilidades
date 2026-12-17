from __future__ import annotations

import ipaddress

from app.core.config import settings


class TargetNotAllowed(ValueError):
    """Raised when a scan target violates the asset or deployment policy."""


def validate_target(
    asset_subnet: str,
    target_ip: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Target must be inside the asset CIDR and allowed by deployment policy."""
    addr = ipaddress.ip_address(target_ip)
    network = ipaddress.ip_network(asset_subnet, strict=False)

    if addr.version != network.version or addr not in network:
        raise TargetNotAllowed(
            f"Target {addr} is outside the asset network {network}"
        )

    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    ) and not settings.allow_special_targets:
        raise TargetNotAllowed(
            "Target IP not allowed (loopback/link-local/multicast/reserved)"
        )

    if addr.is_private and not settings.allow_private_targets:
        raise TargetNotAllowed(
            "Private targets are disabled (ALLOW_PRIVATE_TARGETS=false)"
        )

    allowed_cidrs = [
        ipaddress.ip_network(cidr, strict=False)
        for cidr in settings.scan_allowed_cidrs
    ]
    if allowed_cidrs and not any(addr in cidr for cidr in allowed_cidrs):
        raise TargetNotAllowed("Target is outside SCAN_ALLOWED_CIDRS")

    return addr
