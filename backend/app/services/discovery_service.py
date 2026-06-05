from __future__ import annotations

import asyncio
import ipaddress
import shutil
import subprocess

import structlog

log = structlog.get_logger(__name__)

_MAX_HOSTS = 256  # max hosts to scan in one discovery request


def _parse_network(network_str: str) -> list[str]:
    try:
        net = ipaddress.ip_network(network_str, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid network: {exc}") from exc
    if net.num_addresses > _MAX_HOSTS + 2:
        raise ValueError(f"Network too large (max {_MAX_HOSTS} hosts). Use a /24 or smaller.")
    return [str(h) for h in net.hosts()]


async def _ping_host(ip: str, timeout: float = 1.0) -> bool:
    try:
        proc = await asyncio.create_subprocess_exec(
            "ping", "-n", "1", "-w", str(int(timeout * 1000)), ip,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.wait_for(proc.wait(), timeout=timeout + 0.5)
        return proc.returncode == 0
    except Exception:
        return False


async def _nmap_sweep(network: str) -> list[str]:
    proc = await asyncio.create_subprocess_exec(
        "nmap", "-sn", "-oG", "-", network,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60.0)
    live = []
    for line in stdout.decode().splitlines():
        if "Status: Up" in line:
            parts = line.split()
            if len(parts) >= 2:
                live.append(parts[1])
    return live


async def discover_live_hosts(network_str: str) -> list[str]:
    hosts = _parse_network(network_str)
    log.info("discovery_start", network=network_str, host_count=len(hosts))

    if shutil.which("nmap"):
        try:
            live = await _nmap_sweep(network_str)
            log.info("discovery_nmap_done", live_count=len(live))
            return live
        except Exception as exc:
            log.warning("nmap sweep failed, falling back to ping: %s", exc)

    results = await asyncio.gather(*[_ping_host(ip) for ip in hosts])
    live = [ip for ip, up in zip(hosts, results) if up]
    log.info("discovery_ping_done", live_count=len(live))
    return live
