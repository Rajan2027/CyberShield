import struct

from trafficwatch.dns import parse_dns_query_name


def _dns_query(qname: str, qdcount: int = 1) -> bytes:
    header = struct.pack(">HHHHHH", 1, 0x0100, qdcount, 0, 0, 0)
    question = b""
    for label in qname.split("."):
        question += bytes([len(label)]) + label.encode()
    question += b"\x00"
    question += struct.pack(">HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def test_parse_simple_query():
    assert parse_dns_query_name(_dns_query("example.com")) == "example.com"


def test_parse_subdomain_query():
    assert parse_dns_query_name(_dns_query("www.github.com")) == "www.github.com"


def test_parse_returns_none_for_too_short_payload():
    assert parse_dns_query_name(b"\x00" * 5) is None


def test_parse_returns_none_when_qdcount_is_zero():
    header = struct.pack(">HHHHHH", 1, 0x0100, 0, 0, 0, 0)
    assert parse_dns_query_name(header + b"\x00" * 10) is None


def test_parse_returns_none_on_compression_pointer():
    # A compression pointer (top two bits of the length byte set) isn't valid in a
    # fresh query's QNAME - should be treated as unparseable, not crash.
    header = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    payload = header + b"\xc0\x0c"  # pointer to offset 12
    assert parse_dns_query_name(payload) is None


def test_parse_returns_none_when_terminator_missing():
    header = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    payload = header + b"\x03foo"  # label "foo" but no terminating zero byte
    assert parse_dns_query_name(payload) is None
