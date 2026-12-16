import pytest

from netscan.targets import TargetError, check_authorization, parse_port_spec, resolve_target


def test_resolve_loopback():
    t = resolve_target("127.0.0.1")
    assert t.ip == "127.0.0.1" and t.is_private_or_loopback


def test_resolve_private_ip():
    t = resolve_target("192.168.1.1")
    assert t.is_private_or_loopback


def test_resolve_public_ip_is_not_private():
    t = resolve_target("8.8.8.8")
    assert not t.is_private_or_loopback


def test_unresolvable_host_raises():
    with pytest.raises(TargetError):
        resolve_target("this-host-does-not-exist-xyz.invalid")


def test_authorization_blocks_public_targets_by_default():
    t = resolve_target("8.8.8.8")
    with pytest.raises(TargetError, match="refusing to scan"):
        check_authorization([t], authorized=False)


def test_authorization_allows_public_targets_when_confirmed():
    t = resolve_target("8.8.8.8")
    check_authorization([t], authorized=True)  # must not raise


def test_authorization_never_blocks_private_targets():
    t = resolve_target("127.0.0.1")
    check_authorization([t], authorized=False)  # must not raise


def test_authorization_error_lists_only_the_offending_targets():
    pub = resolve_target("8.8.8.8")
    priv = resolve_target("127.0.0.1")
    with pytest.raises(TargetError) as exc:
        check_authorization([pub, priv], authorized=False)
    assert "8.8.8.8" in str(exc.value)
    assert "127.0.0.1" not in str(exc.value)


@pytest.mark.parametrize("spec,expected", [
    ("80", [80]),
    ("22,80,443", [22, 80, 443]),
    ("1-5", [1, 2, 3, 4, 5]),
    ("22,80-82,443", [22, 80, 81, 82, 443]),
    ("80,80,80", [80]),  # dedup
])
def test_parse_port_spec_valid(spec, expected):
    assert parse_port_spec(spec) == expected


@pytest.mark.parametrize("spec", ["0", "65536", "abc", "80-", "-80", "100-50", "", "  ", "1-100000"])
def test_parse_port_spec_invalid(spec):
    with pytest.raises(TargetError):
        parse_port_spec(spec)


def test_parse_port_spec_rejects_huge_ranges():
    with pytest.raises(TargetError, match="too many ports"):
        parse_port_spec("1-65000")


def test_link_local_metadata_range_is_not_trusted_private():
    import ipaddress
    from netscan.targets import _is_private_or_loopback
    assert not _is_private_or_loopback(ipaddress.ip_address("169.254.169.254"))
