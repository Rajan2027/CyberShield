import struct

import pytest

from trafficwatch.pcap import read_pcap, PcapError


def _global_header(magic=0xA1B2C3D4):
    return struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535, 1)


def _eth_ip_tcp_frame(src="10.0.0.1", dst="10.0.0.2", sport=1234, dport=80,
                       flags=0x02, payload=b""):
    def ip_to_bytes(ip):
        return bytes(int(o) for o in ip.split("."))

    tcp_header = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1000, 0, 0)
    tcp = tcp_header + payload
    total_len = 20 + len(tcp)
    ip_header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total_len, 0, 0, 64, 6, 0,
                             ip_to_bytes(src), ip_to_bytes(dst))
    eth = b"\x00" * 6 + b"\x11" * 6 + struct.pack(">H", 0x0800)
    return eth + ip_header + tcp


def _write_pcap(tmp_path, frames_with_ts):
    path = tmp_path / "test.pcap"
    with open(path, "wb") as fh:
        fh.write(_global_header())
        for ts, frame in frames_with_ts:
            fh.write(struct.pack("<IIII", int(ts), 0, len(frame), len(frame)))
            fh.write(frame)
    return str(path)


def test_read_pcap_parses_tcp_packet(tmp_path):
    frame = _eth_ip_tcp_frame(src="10.0.0.5", dst="10.0.0.6", sport=5555, dport=443, payload=b"hello")
    path = _write_pcap(tmp_path, [(1000, frame)])
    packets = read_pcap(path)
    assert len(packets) == 1
    p = packets[0]
    assert p.src_ip == "10.0.0.5"
    assert p.dst_ip == "10.0.0.6"
    assert p.src_port == 5555
    assert p.dst_port == 443
    assert p.proto == "tcp"
    assert p.payload == b"hello"
    assert p.timestamp == 1000.0


def test_read_pcap_rejects_bad_magic(tmp_path):
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"\x00" * 24)
    with pytest.raises(PcapError):
        read_pcap(str(path))


def test_read_pcap_rejects_too_short_file(tmp_path):
    path = tmp_path / "short.pcap"
    path.write_bytes(b"\x00" * 10)
    with pytest.raises(PcapError):
        read_pcap(str(path))


def test_read_pcap_rejects_truncated_packet_record(tmp_path):
    path = tmp_path / "truncated.pcap"
    with open(path, "wb") as fh:
        fh.write(_global_header())
        # Claims a 100-byte packet but provides none.
        fh.write(struct.pack("<IIII", 1, 0, 100, 100))
    with pytest.raises(PcapError):
        read_pcap(str(path))


def test_read_pcap_ignores_non_ipv4_frames(tmp_path):
    # Ethertype 0x86DD would be IPv6 - unsupported, should just be skipped, not error.
    eth = b"\x00" * 6 + b"\x11" * 6 + struct.pack(">H", 0x86DD) + b"\x00" * 20
    path = _write_pcap(tmp_path, [(1, eth)])
    assert read_pcap(path) == []


def test_read_pcap_multiple_packets_preserve_order(tmp_path):
    frames = [
        (10, _eth_ip_tcp_frame(src="1.1.1.1", sport=1)),
        (20, _eth_ip_tcp_frame(src="2.2.2.2", sport=2)),
        (30, _eth_ip_tcp_frame(src="3.3.3.3", sport=3)),
    ]
    path = _write_pcap(tmp_path, frames)
    packets = read_pcap(path)
    assert [p.src_ip for p in packets] == ["1.1.1.1", "2.2.2.2", "3.3.3.3"]
    assert [p.timestamp for p in packets] == [10.0, 20.0, 30.0]


def test_read_pcap_rejects_non_ethernet_link_type(tmp_path):
    path = tmp_path / "not-ethernet.pcap"
    header = bytearray(_global_header())
    struct.pack_into("<I", header, 20, 101)  # raw IP link type, unsupported here
    path.write_bytes(header)
    with pytest.raises(PcapError, match="Ethernet"):
        read_pcap(str(path))


def test_read_pcap_rejects_trailing_partial_record_header(tmp_path):
    path = tmp_path / "partial-header.pcap"
    path.write_bytes(_global_header() + b"\\x01\\x02")
    with pytest.raises(PcapError, match="truncated packet header"):
        read_pcap(str(path))
