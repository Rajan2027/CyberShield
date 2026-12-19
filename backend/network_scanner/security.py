"""Scan scope, authorization and limits. Every scan target is checked here, on the server.

The browser form shows the same rules, but nothing in the front end is trusted. A target is accepted
only when every address it expands to passes ``ScanPolicy.check_address``. Host names are resolved once,
all resolved addresses are checked, and the scan then connects to those addresses only (the name is
never resolved again), so a DNS answer cannot change after the check.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
from dataclasses import dataclass, field
from typing import cast

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Hard limits. They do not depend on configuration.
MAX_TARGETS_PER_SCAN = 32
MAX_HOSTS_PER_SCAN = 1024
MAX_PORTS_PER_SCAN = 4096
MAX_PROBES_PER_SCAN = 250_000
MAX_HOSTNAME_ADDRESSES = 8
MIN_IPV4_PREFIX = 22
MIN_IPV6_PREFIX = 120
MAX_ACTIVE_SCANS_PER_ORG = 2
MAX_SCANS_PER_HOUR_PER_ORG = 20
DEFAULT_MAX_SECONDS = 3600
DEFAULT_RETENTION_DAYS = 90

AUTHORIZATION_STATEMENT = ("I own these systems or have written permission to scan them, and I accept that "
                           "this scan sends connection attempts to every address listed above.")

# Cloud metadata services. They are link-local for AWS, Azure and GCP, and a fixed address for Alibaba.
_METADATA_ADDRESSES = {ipaddress.ip_address(a) for a in
                       ("169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254")}

TOP_PORTS = (21, 22, 23, 25, 53, 80, 81, 110, 111, 123, 135, 139, 143, 389, 443, 445, 465, 514, 587, 631, 636, 873,
             993, 995, 1080, 1433, 1521, 1723, 2049, 2375, 2376, 3000, 3306, 3389, 4443, 5000, 5060, 5432, 5601,
             5672, 5900, 5985, 5986, 6379, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300,
             10250, 11211, 15672, 27017)

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$")


class ScopeError(ValueError):
    """A target, port list or setting that is not allowed. The message is safe to show to the user."""


def _env_flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.getenv(name, "").strip() or default)
    except ValueError:
        value = default
    return max(low, min(high, value))


def _parse_ranges(raw: str, label: str) -> tuple[IPNetwork, ...]:
    ranges: list[IPNetwork] = []
    for part in raw.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            ranges.append(ipaddress.ip_network(part, strict=False))
        except ValueError as exc:
            # A broken allow list must not silently widen or narrow the scope, so scanning stops until fixed.
            raise ScopeError(f"The scan policy is misconfigured: {label} contains an invalid range.") from exc
    return tuple(ranges)


@dataclass(frozen=True)
class ScanPolicy:
    production: bool = False
    allowed_ranges: tuple[IPNetwork, ...] = ()
    denied_ranges: tuple[IPNetwork, ...] = ()
    allow_loopback: bool = False
    max_seconds: int = DEFAULT_MAX_SECONDS
    retention_days: int = DEFAULT_RETENTION_DAYS

    @property
    def mode(self) -> str:
        if self.allowed_ranges:
            return "allowlist"
        return "locked" if self.production else "private-networks"

    def check_address(self, ip: IPAddress) -> None:
        """Raise ScopeError unless this single address may be scanned."""
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip in _METADATA_ADDRESSES:
            raise ScopeError(f"{ip} is a cloud metadata address and can never be scanned.")
        if ip.is_unspecified:
            raise ScopeError(f"{ip} is the unspecified address and cannot be scanned.")
        if ip.is_multicast:
            raise ScopeError(f"{ip} is a multicast address and cannot be scanned.")
        if ip.is_link_local:
            raise ScopeError(f"{ip} is a link-local address and cannot be scanned.")
        if ip.version == 4 and ip == ipaddress.ip_address("255.255.255.255"):
            raise ScopeError("255.255.255.255 is the broadcast address and cannot be scanned.")
        if ip.is_loopback:
            # Checked before "reserved": Python counts ::1 as reserved, but it is a loopback address.
            if not self.allow_loopback:
                raise ScopeError(f"{ip} is a loopback address. An administrator must enable loopback scanning for a controlled test.")
        elif ip.is_reserved:
            raise ScopeError(f"{ip} is in a reserved range and cannot be scanned.")
        if any(ip in net for net in self.denied_ranges):
            raise ScopeError(f"{ip} is in a range that an administrator has blocked.")
        if self.allowed_ranges:
            if not any(ip in net for net in self.allowed_ranges):
                raise ScopeError(f"{ip} is outside the ranges an administrator has approved for scanning.")
            return
        if self.production:
            raise ScopeError("No scan ranges are approved yet. An administrator must list the allowed ranges first.")
        if not (ip.is_private or ip.is_loopback):
            raise ScopeError(f"{ip} is a public address. Public addresses can only be scanned when an administrator lists them as approved ranges.")

    def describe(self) -> dict:
        return {
            "mode": self.mode,
            "allowed_ranges": [str(n) for n in self.allowed_ranges],
            "extra_blocked_ranges": len(self.denied_ranges),
            "loopback_allowed": self.allow_loopback,
            "always_blocked": ["link-local addresses and cloud metadata services", "multicast, broadcast and reserved addresses",
                               "the unspecified address"],
            "max_seconds": self.max_seconds,
            "retention_days": self.retention_days,
        }


def load_policy(production: bool | None = None) -> ScanPolicy:
    """Read the policy from the environment each time, so a change applies to the next scan."""
    if production is None:
        from backend.control_plane import identity
        production = identity.is_production()
    return ScanPolicy(
        production=production,
        allowed_ranges=_parse_ranges(os.getenv("CYBERSHIELD_SCAN_ALLOWED_RANGES", ""), "the approved ranges"),
        denied_ranges=_parse_ranges(os.getenv("CYBERSHIELD_SCAN_DENIED_RANGES", ""), "the blocked ranges"),
        allow_loopback=_env_flag("CYBERSHIELD_SCAN_ALLOW_LOOPBACK"),
        max_seconds=_env_int("CYBERSHIELD_SCAN_MAX_SECONDS", DEFAULT_MAX_SECONDS, 30, 24 * 3600),
        retention_days=_env_int("CYBERSHIELD_SCAN_RETENTION_DAYS", DEFAULT_RETENTION_DAYS, 1, 3650),
    )


def limits_description() -> dict:
    return {
        "max_targets": MAX_TARGETS_PER_SCAN, "max_hosts": MAX_HOSTS_PER_SCAN, "max_ports": MAX_PORTS_PER_SCAN,
        "max_probes": MAX_PROBES_PER_SCAN, "smallest_ipv4_prefix": f"/{MIN_IPV4_PREFIX}",
        "smallest_ipv6_prefix": f"/{MIN_IPV6_PREFIX}", "max_active_scans": MAX_ACTIVE_SCANS_PER_ORG,
        "max_scans_per_hour": MAX_SCANS_PER_HOUR_PER_ORG,
    }


@dataclass(frozen=True)
class ResolvedTarget:
    raw: str
    kind: str  # "ip", "cidr" or "host"
    normalized: str  # the address, the network, or the lower-cased host name
    addresses: tuple[str, ...]  # every address this target stands for, as text
    host_count: int = field(default=0)


def _check_all(policy: ScanPolicy, addresses: list[IPAddress]) -> None:
    for ip in addresses:
        policy.check_address(ip)


def resolve_target(raw: str, policy: ScanPolicy, resolver=socket.getaddrinfo) -> ResolvedTarget:
    """Validate one target string and expand it. Raises ScopeError with a message safe to show."""
    text = (raw or "").strip()
    if not text:
        raise ScopeError("A target is empty.")
    if len(text) > 253 or any(c.isspace() for c in text) or "%" in text or "\x00" in text:
        raise ScopeError(f"{text[:60]!r} is not a valid target.")
    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=True)
        except ValueError as exc:
            raise ScopeError(f"{text[:60]!r} is not a valid network. Write it as 10.0.0.0/24 with no host bits set.") from exc
        minimum = MIN_IPV4_PREFIX if network.version == 4 else MIN_IPV6_PREFIX
        if network.prefixlen < minimum:
            raise ScopeError(f"{text} is too large. The smallest allowed prefix is /{minimum} (at most {MAX_HOSTS_PER_SCAN} addresses).")
        # /31 and /32 style networks have no network or broadcast address to skip.
        hosts = cast(list[IPAddress], list(network.hosts()) if network.prefixlen < (31 if network.version == 4 else 127) else list(network))
        _check_all(policy, hosts)
        return ResolvedTarget(text, "cidr", str(network), tuple(str(h) for h in hosts), len(hosts))
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        ip = None
    if ip is not None:
        policy.check_address(ip)
        return ResolvedTarget(text, "ip", str(ip), (str(ip),), 1)
    last_label = text.rstrip(".").rsplit(".", 1)[-1]
    if (not _HOSTNAME_RE.match(text) or not re.search(r"[A-Za-z]", last_label) or last_label.lower().startswith("0x")):
        raise ScopeError(f"{text[:60]!r} is not a valid IP address, network or host name.")
    try:
        infos = resolver(text.lower().rstrip("."), None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScopeError(f"{text} could not be resolved.") from exc
    found: list[IPAddress] = []
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if address not in found:
            found.append(address)
    if not found:
        raise ScopeError(f"{text} could not be resolved.")
    if len(found) > MAX_HOSTNAME_ADDRESSES:
        raise ScopeError(f"{text} resolves to more than {MAX_HOSTNAME_ADDRESSES} addresses. Scan the addresses directly instead.")
    # Every address must be allowed. Scanning only the "good" ones of a mixed answer would hide a bypass attempt.
    _check_all(policy, found)
    return ResolvedTarget(text, "host", text.lower().rstrip("."), tuple(str(a) for a in found), len(found))


def resolve_targets(raw_targets: list[str], policy: ScanPolicy, resolver=socket.getaddrinfo) -> list[ResolvedTarget]:
    if not raw_targets:
        raise ScopeError("Add at least one target.")
    if len(raw_targets) > MAX_TARGETS_PER_SCAN:
        raise ScopeError(f"A scan can have at most {MAX_TARGETS_PER_SCAN} targets.")
    resolved: list[ResolvedTarget] = []
    seen: set[str] = set()
    for raw in raw_targets:
        target = resolve_target(raw, policy, resolver)
        if target.normalized in seen:
            continue
        seen.add(target.normalized)
        resolved.append(target)
    total = len(unique_addresses(resolved))
    if total > MAX_HOSTS_PER_SCAN:
        raise ScopeError(f"These targets cover {total} addresses. A scan can cover at most {MAX_HOSTS_PER_SCAN}.")
    return resolved


def unique_addresses(targets: list[ResolvedTarget]) -> list[str]:
    seen: dict[str, None] = {}
    for target in targets:
        for address in target.addresses:
            seen.setdefault(str(ipaddress.ip_address(address)), None)
    return list(seen)


def parse_ports(spec: str) -> list[int]:
    spec = (spec or "top").strip().lower()
    if spec in {"top", "common"}:
        return sorted(TOP_PORTS)
    if len(spec) > 400:
        raise ScopeError("The port list is too long.")
    ports: set[int] = set()
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        if not re.fullmatch(r"\d{1,5}(-\d{1,5})?", token):
            raise ScopeError(f"{token[:20]!r} is not a port or a port range.")
        low, _, high = token.partition("-")
        start, end = int(low), int(high or low)
        if not (1 <= start <= 65535 and 1 <= end <= 65535) or start > end:
            raise ScopeError(f"{token} is outside 1 to 65535 or is written backwards.")
        if end - start + 1 > MAX_PORTS_PER_SCAN:
            raise ScopeError(f"The range {token} is larger than {MAX_PORTS_PER_SCAN} ports.")
        ports.update(range(start, end + 1))
        if len(ports) > MAX_PORTS_PER_SCAN:
            raise ScopeError(f"A scan can check at most {MAX_PORTS_PER_SCAN} ports.")
    if not ports:
        raise ScopeError("Choose at least one port.")
    return sorted(ports)


def check_workload(hosts: int, ports: int, discovery: bool) -> int:
    """Total connection attempts the scan could make. Raises ScopeError above the limit."""
    from backend.network_scanner.engine import DISCOVERY_PORTS
    probes = hosts * ports + (hosts * len(DISCOVERY_PORTS) if discovery and hosts > 1 else 0)
    if probes > MAX_PROBES_PER_SCAN:
        raise ScopeError(f"This scan would make {probes:,} connection attempts. The limit is {MAX_PROBES_PER_SCAN:,}. Use fewer hosts or ports.")
    return probes
