from __future__ import annotations

import asyncio
import ipaddress

import structlog

log = structlog.get_logger()

_PROBE_PORTS = [22, 80, 443, 445, 3389, 8080, 8443]
_PROBE_TIMEOUT = 0.5
_MAX_CONCURRENT = 100
MAX_NETWORK_HOSTS = 1024  # /22


async def _probe_host(ip: str) -> bool:
    for port in _PROBE_PORTS:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=_PROBE_TIMEOUT
            )
            writer.close()
            await writer.wait_closed()
            return True
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            continue
    return False


async def discover_hosts(network_cidr: str) -> list[str]:
    """Probe each host in CIDR range; return IPs with at least one open port."""
    try:
        network = ipaddress.ip_network(network_cidr, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR: {exc}") from exc

    hosts = list(network.hosts())
    if len(hosts) > MAX_NETWORK_HOSTS:
        raise ValueError(
            f"Network too large: {len(hosts)} hosts (max {MAX_NETWORK_HOSTS}, use /{32 - (MAX_NETWORK_HOSTS - 1).bit_length()} or smaller)"
        )

    log.info("discovery_started", network=network_cidr, host_count=len(hosts))

    sem = asyncio.Semaphore(_MAX_CONCURRENT)

    async def _probe(ip: str) -> tuple[str, bool]:
        async with sem:
            return ip, await _probe_host(ip)

    results = await asyncio.gather(*[_probe(str(h)) for h in hosts])
    live = [ip for ip, alive in results if alive]

    log.info("discovery_complete", network=network_cidr, live=len(live))
    return live
