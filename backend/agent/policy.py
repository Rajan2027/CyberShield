"""Fail-closed local policy validation for CyberShield agent job payloads."""
from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlsplit

CAPABILITIES = {
    "logsift.analyze",
    "phishnet.analyze",
    "trafficwatch.analyze",
    "crypto.scan",
    "netscan.scan",
}
# Capabilities the agent build can actually execute. netscan.scan stays disabled on purpose:
# an active network scan needs stronger authorization and worker isolation first (see worker.py).
ENABLED_CAPABILITIES = frozenset(CAPABILITIES - {"netscan.scan"})
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def is_allowed_scan_target(value: Any) -> bool:
    """True only for ordinary private-range or loopback unicast addresses.

    ipaddress.is_private is deliberately not trusted on its own: it also covers 0.0.0.0,
    link-local (169.254.0.0/16 incl. cloud metadata, fe80::/10), reserved and documentation
    ranges, none of which are legitimate internal scan targets.
    """
    if not isinstance(value, str):
        return False
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:  # checked first: ::1 also sits inside the IPv6 "reserved" ::/8 block
        return True
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        return False
    if ip.is_global:
        return False
    # Documentation / benchmarking / CGNAT style ranges report is_private but are not LAN hosts.
    blocked = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "100.64.0.0/10",
               "192.0.0.0/24", "2001:db8::/32")
    return ip.is_private and not any(ip in ipaddress.ip_network(n) for n in blocked if ip.version == ipaddress.ip_network(n).version)


def validate_control_plane_url(url: str) -> str:
    """HTTPS everywhere; plain HTTP only for an exact loopback host (not a look-alike prefix)."""
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return url.rstrip("/")
    if parts.scheme == "http" and parts.hostname in _LOOPBACK_HOSTS:
        return url.rstrip("/")
    raise ValueError("HTTPS is required except for an exact loopback host (127.0.0.1, localhost, ::1)")


_FORBIDDEN_KEYS = {"command", "cmd", "shell", "script", "code", "executable", "url", "callback_url"}


def validate_capability_payload(capability: str, payload: dict[str, Any]) -> dict[str, Any]:
    if capability not in CAPABILITIES:
        raise ValueError("Unsupported capability")
    if not isinstance(payload, dict) or any(str(k).lower() in _FORBIDDEN_KEYS for k in payload):
        raise ValueError("Payload contains unsupported or executable fields")
    if capability in {"logsift.analyze", "phishnet.analyze", "trafficwatch.analyze"}:
        if set(payload) != {"source", "max_bytes"} or payload["source"] != "local-file":
            raise ValueError("Analysis jobs must reference a local file only")
        if not isinstance(payload["max_bytes"], int) or isinstance(payload["max_bytes"], bool) or not 1 <= payload["max_bytes"] <= 10 * 1024 * 1024:
            raise ValueError("Invalid local file size limit")
    elif capability == "crypto.scan":
        if set(payload) != {"source", "max_files"} or payload["source"] != "local-directory":
            raise ValueError("Crypto scan must reference a local directory only")
        if not isinstance(payload["max_files"], int) or isinstance(payload["max_files"], bool) or not 1 <= payload["max_files"] <= 250:
            raise ValueError("Invalid file count limit")
    elif capability == "netscan.scan":
        if set(payload) != {"targets", "ports", "authorization_ref"}:
            raise ValueError("Network scan requires targets, ports and an authorization reference")
        targets = payload["targets"]
        if not isinstance(targets, list) or not 1 <= len(targets) <= 10:
            raise ValueError("One to ten explicit IP targets are required")
        for target in targets:
            if not is_allowed_scan_target(target):
                raise ValueError("Only private-range or loopback unicast targets are permitted by default")
        if not isinstance(payload["ports"], str) or len(payload["ports"]) > 256:
            raise ValueError("Invalid port specification")
        if not isinstance(payload["authorization_ref"], str) or not 3 <= len(payload["authorization_ref"]) <= 128:
            raise ValueError("A valid authorization reference is required")
    return payload
