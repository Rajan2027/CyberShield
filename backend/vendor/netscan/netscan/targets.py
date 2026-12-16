"""Parsing and safety-gating of scan targets.

The safety gate is deliberately a hard refusal, not a warning: scanning a host you don't
have permission to test is a decision the person running this tool has to make
explicitly, every time, for every target outside their own private network.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass


class TargetError(ValueError):
    """Raised for a target that can't be parsed or isn't allowed. Safe to show to the user."""


@dataclass(frozen=True)
class Target:
    host: str  # as typed by the user
    ip: str  # resolved
    is_private_or_loopback: bool


def _is_private_or_loopback(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Allow RFC1918 private networks and loopback without an extra acknowledgement.

    Link-local, multicast, reserved and public ranges are not treated as trusted
    private LAN targets (notably 169.254.169.254 cloud metadata addresses).
    """
    if ip.is_loopback:
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in network for network in (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
        ))
    return ip in ipaddress.ip_network("fc00::/7")


def resolve_target(host: str) -> Target:
    try:
        ip_str = socket.gethostbyname(host)
    except socket.gaierror as e:
        raise TargetError(f"could not resolve host: {host}") from e
    ip = ipaddress.ip_address(ip_str)
    return Target(host=host, ip=ip_str, is_private_or_loopback=_is_private_or_loopback(ip))


def check_authorization(targets: list[Target], authorized: bool) -> None:
    """Refuses (raises TargetError) if any target is outside private/loopback ranges and
    the operator hasn't explicitly confirmed authorization with --authorized."""
    if authorized:
        return
    public = [t for t in targets if not t.is_private_or_loopback]
    if public:
        names = ", ".join(f"{t.host} ({t.ip})" for t in public)
        raise TargetError(
            f"refusing to scan non-private target(s) without --authorized: {names}\n"
            "Only scan hosts you own or have explicit written permission to test. "
            "If that's the case here, re-run with --authorized to confirm it."
        )


def parse_port_spec(spec: str) -> list[int]:
    """Parses '22,80,443' or '1-1024' or a mix like '22,80,1000-1010' into a sorted,
    deduplicated list of ports. Raises TargetError on anything out of range or malformed."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, _, hi_s = part.partition("-")
            try:
                lo, hi = int(lo_s), int(hi_s)
            except ValueError as e:
                raise TargetError(f"invalid port range: {part}") from e
            if lo > hi:
                raise TargetError(f"invalid port range (start > end): {part}")
        else:
            try:
                lo = hi = int(part)
            except ValueError as e:
                raise TargetError(f"invalid port: {part}") from e
        if lo < 1 or hi > 65535:
            raise TargetError(f"port out of range (1-65535): {part}")
        ports.update(range(lo, hi + 1))
    if not ports:
        raise TargetError("no ports specified")
    if len(ports) > 20000:
        raise TargetError(f"too many ports requested ({len(ports)}); scan in smaller batches")
    return sorted(ports)
