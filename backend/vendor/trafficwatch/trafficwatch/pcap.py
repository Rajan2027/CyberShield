"""A small, dependency-free .pcap reader and Ethernet/IPv4/TCP/UDP/DNS parser.

Only classic (non-pcapng) .pcap files are supported - the format scapy, tcpdump
`-w`, and Wireshark's "Export as .pcap" all produce. This reads the file's raw
bytes with the standard library's `struct` module; nothing here touches a network
interface or any live traffic.

Deliberately simplified versus a production parser: no TCP stream reassembly (each
packet's payload is inspected on its own, not reassembled across segments), no
VLAN tags, no IPv6. Good enough for the traffic patterns this tool is built to spot,
and documented as a limitation rather than silently wrong.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

MAGIC_LE = 0xA1B2C3D4
MAGIC_LE_NS = 0xA1B23C4D
MAGIC_BE = 0xD4C3B2A1
MAGIC_BE_NS = 0x4D3CB2A1

ETHERTYPE_IPV4 = 0x0800
PROTO_TCP = 6
PROTO_UDP = 17

TCP_FLAG_FIN = 0x01
TCP_FLAG_SYN = 0x02
TCP_FLAG_RST = 0x04
TCP_FLAG_ACK = 0x10


class PcapError(ValueError):
    pass


@dataclass(frozen=True)
class Packet:
    index: int
    timestamp: float
    src_ip: str
    dst_ip: str
    proto: str  # "tcp", "udp", or "other"
    src_port: int | None
    dst_port: int | None
    tcp_flags: int | None
    payload: bytes
    length: int


def _ip_to_str(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def _parse_ipv4_and_up(frame: bytes, index: int, ts: float) -> Packet | None:
    # Ethernet header + minimum IPv4 header.
    if len(frame) < 34:
        return None
    ethertype = struct.unpack_from(">H", frame, 12)[0]
    if ethertype != ETHERTYPE_IPV4:
        return None

    ip_start = 14
    ver_ihl = frame[ip_start]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(frame) < ip_start + ihl:
        return None
    total_len = struct.unpack_from(">H", frame, ip_start + 2)[0]
    if total_len < ihl or ip_start + total_len > len(frame):
        return None
    # Fragmented IPv4 packets are not reassembled. Skip them rather than
    # interpreting a non-initial fragment as a TCP/UDP header.
    fragment_field = struct.unpack_from(">H", frame, ip_start + 6)[0]
    if fragment_field & 0x3FFF:
        return None
    protocol = frame[ip_start + 9]
    src_ip = _ip_to_str(frame[ip_start + 12:ip_start + 16])
    dst_ip = _ip_to_str(frame[ip_start + 16:ip_start + 20])
    ip_payload = frame[ip_start + ihl:ip_start + total_len]

    if protocol == PROTO_TCP:
        if len(ip_payload) < 20:
            return None
        src_port, dst_port = struct.unpack_from(">HH", ip_payload, 0)
        data_offset = ((ip_payload[12] >> 4) & 0x0F) * 4
        if data_offset < 20 or data_offset > len(ip_payload):
            return None
        flags = ip_payload[13]
        payload = ip_payload[data_offset:]
        return Packet(index=index, timestamp=ts, src_ip=src_ip, dst_ip=dst_ip, proto="tcp",
                      src_port=src_port, dst_port=dst_port, tcp_flags=flags,
                      payload=bytes(payload), length=len(frame))

    if protocol == PROTO_UDP:
        if len(ip_payload) < 8:
            return None
        src_port, dst_port, udp_len = struct.unpack_from(">HHH", ip_payload, 0)
        if udp_len < 8 or udp_len > len(ip_payload):
            return None
        payload = ip_payload[8:udp_len]
        return Packet(index=index, timestamp=ts, src_ip=src_ip, dst_ip=dst_ip, proto="udp",
                      src_port=src_port, dst_port=dst_port, tcp_flags=None,
                      payload=bytes(payload), length=len(frame))

    return Packet(index=index, timestamp=ts, src_ip=src_ip, dst_ip=dst_ip, proto="other",
                  src_port=None, dst_port=None, tcp_flags=None, payload=b"", length=len(frame))


def read_pcap(path: str, max_bytes: int = 20 * 1024 * 1024, max_packets: int = 250_000) -> list[Packet]:
    """Read a bounded classic Ethernet PCAP file.

    PCAPNG, non-Ethernet link types, IPv6, VLAN, and IP fragment reassembly are
    intentionally unsupported and rejected/skipped rather than misparsed.
    """
    with open(path, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise PcapError(f"capture exceeds the {max_bytes}-byte limit")
    if len(data) < 24:
        raise PcapError("file too short to be a valid pcap")

    magic = struct.unpack_from("<I", data, 0)[0]
    if magic in (MAGIC_LE, MAGIC_LE_NS):
        endian = "<"
        nanosec = magic == MAGIC_LE_NS
    elif magic in (MAGIC_BE, MAGIC_BE_NS):
        endian = ">"
        nanosec = magic == MAGIC_BE_NS
    else:
        raise PcapError(f"not a classic pcap file (unrecognized magic number: {magic:#x})")

    major, minor = struct.unpack_from(endian + "HH", data, 4)
    snaplen, network = struct.unpack_from(endian + "II", data, 16)
    if major != 2 or minor not in (3, 4):
        raise PcapError(f"unsupported PCAP version {major}.{minor}")
    if network != 1:
        raise PcapError("only Ethernet-link-layer PCAP files are supported")
    if snaplen == 0 or snaplen > max_bytes:
        raise PcapError("invalid PCAP snapshot length")

    offset = 24
    packets: list[Packet] = []
    index = 0
    fractional_limit = 1_000_000_000 if nanosec else 1_000_000
    while offset < len(data):
        if offset + 16 > len(data):
            raise PcapError(f"truncated packet header at offset {offset}")
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        if ts_frac >= fractional_limit:
            raise PcapError(f"invalid packet timestamp fraction at record {index}")
        if incl_len > snaplen or incl_len > max_bytes or orig_len < incl_len:
            raise PcapError(f"invalid packet length at record {index}")
        if offset + incl_len > len(data):
            raise PcapError(f"truncated packet record at offset {offset}")
        frame = data[offset:offset + incl_len]
        offset += incl_len
        ts = ts_sec + (ts_frac / fractional_limit)
        pkt = _parse_ipv4_and_up(frame, index, ts)
        if pkt is not None:
            packets.append(pkt)
            if len(packets) > max_packets:
                raise PcapError(f"capture exceeds the {max_packets}-packet limit")
        index += 1
    return packets
