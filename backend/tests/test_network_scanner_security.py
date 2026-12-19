"""Scope, authorization and input-validation rules. No network traffic: names are resolved by a fake resolver."""
import ipaddress
import socket

import pytest

from backend.network_scanner import security
from backend.network_scanner.security import ScanPolicy, ScopeError

DEV = ScanPolicy(production=False)
LOOPBACK = ScanPolicy(production=False, allow_loopback=True)


def fake_resolver(mapping):
    def resolve(host, port, type=0):  # noqa: A002 - mirrors socket.getaddrinfo
        if host not in mapping:
            raise socket.gaierror("not found")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, 0)) for addr in mapping[host]]
    return resolve


# ---------------------------------------------------------------- IP and CIDR validation
@pytest.mark.parametrize("target,count", [("10.0.0.5", 1), ("192.168.1.0/24", 254), ("172.16.0.0/22", 1022),
                                          ("10.1.1.0/30", 2), ("10.1.1.4/31", 2), ("fd00::1", 1), ("fd00::/120", 255)])
def test_valid_private_targets_expand(target, count):
    resolved = security.resolve_target(target, DEV)
    assert resolved.host_count == count and len(resolved.addresses) == count


@pytest.mark.parametrize("target", ["10.0.0.0/21", "10.0.0.0/8", "fd00::/64", "10.0.0.5/24", "10.0.0.0/33", "300.1.1.1", "10.0.0",
                                    "10.0.0.1-5", "", "   ", "fe80::1%eth0", "10.0.0.1\x00", "a" * 300])
def test_malformed_or_oversized_targets_are_refused(target):
    with pytest.raises(ScopeError):
        security.resolve_target(target, DEV)


@pytest.mark.parametrize("target,word", [
    ("169.254.169.254", "metadata"), ("169.254.1.1", "link-local"), ("0.0.0.0", "unspecified"), ("224.0.0.1", "multicast"),
    ("255.255.255.255", "broadcast"), ("240.0.0.1", "reserved"), ("fe80::1", "link-local"), ("ff02::1", "multicast"),
    ("::ffff:169.254.169.254", "metadata"), ("127.0.0.1", "loopback"), ("::1", "loopback"), ("100.100.100.200", "metadata"),
    ("fd00:ec2::254", "metadata")])
def test_special_addresses_are_blocked_even_in_development(target, word):
    with pytest.raises(ScopeError, match=word):
        security.resolve_target(target, DEV)


def test_metadata_address_is_blocked_even_when_loopback_and_allowlist_permit_everything():
    wide = ScanPolicy(allow_loopback=True, allowed_ranges=(ipaddress.ip_network("0.0.0.0/0"),))
    with pytest.raises(ScopeError, match="metadata"):
        security.resolve_target("169.254.169.254", wide)
    with pytest.raises(ScopeError, match="link-local"):
        security.resolve_target("169.254.169.0/24", wide)  # a range that contains it is refused as a whole


def test_loopback_needs_an_explicit_administrator_setting():
    assert security.resolve_target("127.0.0.1", LOOPBACK).addresses == ("127.0.0.1",)
    assert security.resolve_target("::1", LOOPBACK).addresses == ("::1",)


def test_public_addresses_need_an_approved_range():
    with pytest.raises(ScopeError, match="public"):
        security.resolve_target("8.8.8.8", DEV)
    approved = ScanPolicy(allowed_ranges=(ipaddress.ip_network("203.0.113.0/24"),))
    assert security.resolve_target("203.0.113.9", approved).addresses == ("203.0.113.9",)
    with pytest.raises(ScopeError, match="outside"):
        security.resolve_target("203.0.114.9", approved)
    with pytest.raises(ScopeError, match="outside"):
        security.resolve_target("10.0.0.5", approved)  # an allow list replaces the private-network default


def test_production_without_an_allow_list_scans_nothing():
    locked = ScanPolicy(production=True)
    assert locked.mode == "locked"
    with pytest.raises(ScopeError, match="No scan ranges are approved"):
        security.resolve_target("10.0.0.5", locked)


def test_blocked_ranges_override_the_allow_list():
    policy = ScanPolicy(allowed_ranges=(ipaddress.ip_network("10.0.0.0/8"),), denied_ranges=(ipaddress.ip_network("10.9.0.0/16"),))
    assert security.resolve_target("10.1.0.1", policy)
    with pytest.raises(ScopeError, match="blocked"):
        security.resolve_target("10.9.0.1", policy)
    with pytest.raises(ScopeError, match="blocked"):
        security.resolve_target("10.9.0.0/24", policy)


def test_a_network_is_refused_when_any_address_in_it_is_out_of_scope():
    policy = ScanPolicy(allowed_ranges=(ipaddress.ip_network("10.0.0.0/25"),))
    with pytest.raises(ScopeError, match="outside"):
        security.resolve_target("10.0.0.0/24", policy)  # the upper half is not approved


def test_policy_reads_the_environment_and_fails_closed_on_a_bad_range(monkeypatch):
    monkeypatch.setenv("CYBERSHIELD_SCAN_ALLOWED_RANGES", "10.0.0.0/24, 192.168.5.0/24")
    monkeypatch.setenv("CYBERSHIELD_SCAN_ALLOW_LOOPBACK", "1")
    policy = security.load_policy(production=True)
    assert [str(n) for n in policy.allowed_ranges] == ["10.0.0.0/24", "192.168.5.0/24"] and policy.allow_loopback
    monkeypatch.setenv("CYBERSHIELD_SCAN_ALLOWED_RANGES", "10.0.0.0/24, not-a-range")
    with pytest.raises(ScopeError, match="misconfigured"):
        security.load_policy(production=True)
    monkeypatch.setenv("CYBERSHIELD_SCAN_ALLOWED_RANGES", "")
    monkeypatch.setenv("CYBERSHIELD_SCAN_DENIED_RANGES", "garbage")
    with pytest.raises(ScopeError, match="misconfigured"):
        security.load_policy(production=False)


# ---------------------------------------------------------------- host names and SSRF
def test_hostname_resolving_to_a_private_address_is_allowed_and_pinned():
    resolver = fake_resolver({"app.internal.example": ["10.0.0.7"]})
    target = security.resolve_target("App.Internal.Example", DEV, resolver)
    assert target.kind == "host" and target.addresses == ("10.0.0.7",) and target.normalized == "app.internal.example"


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.169.254", "0.0.0.0", "8.8.8.8"])
def test_hostname_pointing_at_a_forbidden_address_is_refused(address):
    with pytest.raises(ScopeError):
        security.resolve_target("evil.example.com", DEV, fake_resolver({"evil.example.com": [address]}))


def test_one_forbidden_address_in_a_mixed_dns_answer_refuses_the_whole_name():
    resolver = fake_resolver({"mixed.example.com": ["10.0.0.5", "169.254.169.254"]})
    with pytest.raises(ScopeError, match="metadata"):
        security.resolve_target("mixed.example.com", DEV, resolver)


def test_hostname_that_resolves_to_too_many_addresses_or_none_is_refused():
    many = fake_resolver({"big.example.com": [f"10.0.0.{i}" for i in range(1, 12)]})
    with pytest.raises(ScopeError, match="more than"):
        security.resolve_target("big.example.com", DEV, many)
    with pytest.raises(ScopeError, match="could not be resolved"):
        security.resolve_target("missing.example.com", DEV, fake_resolver({}))


@pytest.mark.parametrize("target", ["2130706433", "0x7f.1", "0x7f000001", "017700000001", "localhost\\evil", "a_b/c",
                                    "-bad.example.com", "exa mple.com", "host;id", "$(id)", "10.0.0.1;ls", "`id`", "a|b",
                                    "10.0.0.1&&id", "a" * 64 + ".com"])
def test_numeric_tricks_and_shell_characters_are_not_valid_hosts(target):
    # None of these is passed to a shell, and none resolves: they are refused before any lookup.
    def boom(*_a, **_k):
        raise AssertionError("a lookup must not happen for an invalid name")
    with pytest.raises(ScopeError):
        security.resolve_target(target, DEV, boom)


def test_targets_are_deduplicated_and_capped():
    resolved = security.resolve_targets(["10.0.0.1", "10.0.0.1", "10.0.0.0/30"], DEV)
    assert security.unique_addresses(resolved) == ["10.0.0.1", "10.0.0.2"]
    with pytest.raises(ScopeError, match="at most"):
        security.resolve_targets([f"10.0.0.{i}" for i in range(1, 40)], DEV)
    with pytest.raises(ScopeError, match="at least one"):
        security.resolve_targets([], DEV)
    with pytest.raises(ScopeError, match="cover"):
        security.resolve_targets(["10.0.0.0/22", "10.0.4.0/22"], DEV)


# ---------------------------------------------------------------- ports and workload
def test_port_specs():
    assert security.parse_ports("22,80,443") == [22, 80, 443]
    assert security.parse_ports("20-22, 22, 8080") == [20, 21, 22, 8080]
    assert 443 in security.parse_ports("top") and len(security.parse_ports("top")) < 100
    assert security.parse_ports("") == security.parse_ports("top")


@pytest.mark.parametrize("spec", ["0", "65536", "80-70", "1-5000", "abc", "22;ls", "1-2-3", "-5", ",", "1,x", "9" * 8, "1-65535", "x" * 500])
def test_bad_port_specs_are_refused(spec):
    with pytest.raises(ScopeError):
        security.parse_ports(spec)


def test_workload_limit_blocks_resource_exhaustion():
    assert security.check_workload(1, 4096, True) == 4096
    assert security.check_workload(1000, 100, True) == 100_000 + 9_000
    with pytest.raises(ScopeError, match="connection attempts"):
        security.check_workload(1000, 1000, True)


def test_describe_never_lists_environment_variable_names():
    text = str(ScanPolicy().describe()) + str(security.limits_description())
    assert "CYBERSHIELD" not in text
