import base64
import struct

from trafficwatch.detectors import (
    detect_plaintext_credentials,
    detect_port_scan,
    detect_beaconing,
    detect_suspicious_dns,
)
from trafficwatch.pcap import Packet, TCP_FLAG_SYN, TCP_FLAG_ACK


def tcp_pkt(t, src="10.0.0.1", dst="10.0.0.2", sport=1000, dport=80, flags=TCP_FLAG_SYN, payload=b""):
    return Packet(index=0, timestamp=t, src_ip=src, dst_ip=dst, proto="tcp",
                  src_port=sport, dst_port=dport, tcp_flags=flags, payload=payload, length=0)


def udp_pkt(t, src="10.0.0.1", dst="8.8.8.8", sport=5000, dport=53, payload=b""):
    return Packet(index=0, timestamp=t, src_ip=src, dst_ip=dst, proto="udp",
                  src_port=sport, dst_port=dport, tcp_flags=None, payload=payload, length=0)


def dns_query(qname: str) -> bytes:
    header = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    q = b""
    for label in qname.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    return header + q


# ------------------------------------------------------------- plaintext creds ----
def test_http_basic_auth_detected_and_decoded():
    creds = base64.b64encode(b"admin:secret").decode()
    payload = f"GET / HTTP/1.1\r\nAuthorization: Basic {creds}\r\n\r\n".encode()
    alerts = detect_plaintext_credentials([tcp_pkt(0, dport=80, payload=payload)])
    assert len(alerts) == 1
    assert "admin:secret" in alerts[0].evidence[0]


def test_ftp_user_pass_detected():
    pkts = [
        tcp_pkt(0, dport=21, payload=b"USER bob\r\n"),
        tcp_pkt(1, dport=21, payload=b"PASS hunter2\r\n"),
    ]
    alerts = detect_plaintext_credentials(pkts)
    assert len(alerts) == 1
    assert alerts[0].count == 2


def test_http_form_password_detected():
    payload = b"POST /login HTTP/1.1\r\n\r\nusername=bob&password=hunter2"
    alerts = detect_plaintext_credentials([tcp_pkt(0, dport=80, payload=payload)])
    assert len(alerts) == 1


def test_plaintext_credentials_ignores_ordinary_traffic():
    pkts = [tcp_pkt(0, dport=443, payload=b"\x16\x03\x01encryptedbytes")]
    assert detect_plaintext_credentials(pkts) == []


def test_plaintext_credentials_ignores_https_json_without_password_field():
    payload = b'POST /api HTTP/1.1\r\n\r\n{"user":"bob","token":"abc123"}'
    assert detect_plaintext_credentials([tcp_pkt(0, dport=443, payload=payload)]) == []


# ------------------------------------------------------------------ port scan ----
def test_port_scan_fires_at_threshold():
    pkts = [tcp_pkt(i * 0.5, dport=100 + i) for i in range(10)]
    alerts = detect_port_scan(pkts, distinct_port_threshold=10, window_seconds=10)
    assert len(alerts) == 1
    assert alerts[0].count == 10


def test_port_scan_does_not_fire_below_threshold():
    pkts = [tcp_pkt(i * 0.5, dport=100 + i) for i in range(9)]
    assert detect_port_scan(pkts, distinct_port_threshold=10, window_seconds=10) == []


def test_port_scan_does_not_fire_when_spread_outside_window():
    pkts = [tcp_pkt(i * 20, dport=100 + i) for i in range(10)]
    assert detect_port_scan(pkts, distinct_port_threshold=10, window_seconds=10) == []


def test_port_scan_ignores_repeated_connections_to_the_same_port():
    # Same port, many times - not a scan (no distinct ports).
    pkts = [tcp_pkt(i * 0.5, dport=80) for i in range(20)]
    assert detect_port_scan(pkts, distinct_port_threshold=10, window_seconds=10) == []


def test_port_scan_separates_different_destination_hosts():
    # 5 ports on host A, 5 different ports on host B - neither alone reaches 10.
    pkts = [tcp_pkt(i * 0.5, dst="10.0.0.50", dport=100 + i) for i in range(5)]
    pkts += [tcp_pkt(i * 0.5, dst="10.0.0.60", dport=200 + i) for i in range(5)]
    assert detect_port_scan(pkts, distinct_port_threshold=10, window_seconds=10) == []


# ------------------------------------------------------------------ beaconing ----
def test_beaconing_fires_on_regular_intervals():
    pkts = [tcp_pkt(i * 60.0, dst="203.0.113.99", dport=4444) for i in range(6)]
    alerts = detect_beaconing(pkts, min_connections=5)
    assert len(alerts) == 1
    assert alerts[0].count == 6


def test_beaconing_does_not_fire_below_min_connections():
    pkts = [tcp_pkt(i * 60.0, dst="203.0.113.99", dport=4444) for i in range(4)]
    assert detect_beaconing(pkts, min_connections=5) == []


def test_beaconing_does_not_fire_on_irregular_human_like_intervals():
    # Same number of connections, but spaced out unevenly like a human browsing.
    offsets = [0, 12, 55, 61, 130, 310]
    pkts = [tcp_pkt(float(o), dst="203.0.113.99", dport=4444) for o in offsets]
    assert detect_beaconing(pkts, min_connections=5) == []


def test_beaconing_ignores_non_syn_packets():
    # SYN-ACK replies and data packets shouldn't be counted as new "connections".
    pkts = [tcp_pkt(i * 60.0, dst="203.0.113.99", dport=4444,
                     flags=TCP_FLAG_SYN | TCP_FLAG_ACK) for i in range(6)]
    assert detect_beaconing(pkts, min_connections=5) == []


# -------------------------------------------------------------- suspicious dns ----
def test_suspicious_dns_flags_long_high_entropy_label():
    name = "qv7j2kx9mz3plr8tbnc5wysf1adeh6ou4gi0.exfil.example"
    alerts = detect_suspicious_dns([udp_pkt(0, payload=dns_query(name))])
    assert len(alerts) == 1


def test_suspicious_dns_flags_bad_tld():
    alerts = detect_suspicious_dns([udp_pkt(0, payload=dns_query("shop.xyz"))])
    assert len(alerts) == 1


def test_suspicious_dns_ignores_normal_domains():
    pkts = [udp_pkt(i, payload=dns_query(d)) for i, d in
            enumerate(["example.com", "www.github.com", "mail.google.com"])]
    assert detect_suspicious_dns(pkts) == []


def test_suspicious_dns_ignores_short_label_even_if_tld_is_fine():
    alerts = detect_suspicious_dns([udp_pkt(0, payload=dns_query("api.example.com"))])
    assert alerts == []


def test_suspicious_dns_ignores_non_dns_udp_traffic():
    pkts = [udp_pkt(0, dport=123, payload=b"\x00" * 48)]  # NTP, not DNS
    assert detect_suspicious_dns(pkts) == []
