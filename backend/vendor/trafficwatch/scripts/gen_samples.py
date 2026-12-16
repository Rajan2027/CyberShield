"""Generates samples/sample.pcap: synthetic network traffic with one deliberately
crafted scenario per detector, mixed in among plenty of benign traffic that should
trigger nothing. Fully deterministic (fixed timestamps, no randomness) so tests can
assert exact alert counts.

Uses scapy only to build the .pcap file - a dev-only convenience for constructing
valid packet bytes. The trafficwatch package itself never imports scapy; it parses
the resulting file with its own dependency-free pcap/Ethernet/IP/TCP/UDP/DNS code in
trafficwatch/pcap.py and trafficwatch/dns.py.

Every address and payload here is synthetic - documentation-range IPs (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, RFC 5737) and private ranges, made up for this
sample, never captured from a real network.
"""
from __future__ import annotations

import base64
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw, wrpcap

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "samples" / "sample.pcap"

SRC_MAC = "aa:bb:cc:00:00:01"
DST_MAC = "aa:bb:cc:00:00:02"


def _eth(ip_layer, t):
    pkt = Ether(src=SRC_MAC, dst=DST_MAC) / ip_layer
    pkt.time = t
    return pkt


def main() -> None:
    packets = []
    t = 1_000_000.0  # arbitrary fixed epoch base, so output is byte-identical every run

    # --- benign traffic: a few ordinary HTTPS-looking and DNS connections --------
    for i in range(5):
        src = f"10.0.0.{10 + i}"
        packets.append(_eth(
            IP(src=src, dst="203.0.113.1") / TCP(sport=40000 + i, dport=443, flags="S"),
            t + i * 5,
        ))
    for i, domain in enumerate(["example.com", "github.com", "python.org"]):
        packets.append(_eth(
            IP(src="10.0.0.20", dst="8.8.8.8") /
            UDP(sport=50000 + i, dport=53) /
            DNS(id=i, qd=DNSQR(qname=domain)),
            t + 50 + i * 3,
        ))

    # --- scenario 1a: HTTP Basic Auth credentials in cleartext -------------------
    creds = base64.b64encode(b"admin:password123").decode()
    http_req = (
        f"GET /secure HTTP/1.1\r\nHost: intranet.example\r\n"
        f"Authorization: Basic {creds}\r\n\r\n"
    ).encode()
    packets.append(_eth(
        IP(src="10.0.0.30", dst="198.51.100.5") / TCP(sport=41000, dport=80, flags="PA") / Raw(load=http_req),
        t + 200,
    ))

    # --- scenario 1b: FTP cleartext login -----------------------------------------
    packets.append(_eth(
        IP(src="10.0.0.31", dst="198.51.100.6") / TCP(sport=41010, dport=21, flags="PA") / Raw(load=b"USER bob\r\n"),
        t + 210,
    ))
    packets.append(_eth(
        IP(src="10.0.0.31", dst="198.51.100.6") / TCP(sport=41010, dport=21, flags="PA") / Raw(load=b"PASS hunter2\r\n"),
        t + 211,
    ))

    # --- scenario 2: port scan - one source probing many ports on one target -----
    scan_src = "198.51.100.77"
    scan_dst = "10.0.0.50"
    scan_start = t + 300
    for i, port in enumerate([21, 22, 23, 25, 80, 110, 139, 143, 443, 445, 3306, 3389]):
        packets.append(_eth(
            IP(src=scan_src, dst=scan_dst) / TCP(sport=42000 + i, dport=port, flags="S"),
            scan_start + i * 0.2,
        ))

    # --- scenario 3: beaconing - regular check-ins to the same C2-style endpoint -
    beacon_src = "10.0.0.60"
    beacon_dst = "203.0.113.99"
    beacon_start = t + 400
    for i in range(6):
        packets.append(_eth(
            IP(src=beacon_src, dst=beacon_dst) / TCP(sport=43000 + i, dport=4444, flags="S"),
            beacon_start + i * 60.0,  # exactly every 60s - a human/bursty app wouldn't do this
        ))

    # --- scenario 4: suspicious DNS - a long high-entropy label + a bad TLD ------
    tunnel_label = "qv7j2kx9mz3plr8tbnc5wysf1adeh6ou4gi0"  # 37 chars, high entropy, no real words
    packets.append(_eth(
        IP(src="10.0.0.70", dst="8.8.8.8") /
        UDP(sport=51000, dport=53) /
        DNS(id=100, qd=DNSQR(qname=f"{tunnel_label}.exfil.example")),
        t + 500,
    ))
    packets.append(_eth(
        IP(src="10.0.0.70", dst="8.8.8.8") /
        UDP(sport=51001, dport=53) /
        DNS(id=101, qd=DNSQR(qname="totally-legit-shop.xyz")),
        t + 505,
    ))

    # --- more benign traffic after everything else --------------------------------
    packets.append(_eth(
        IP(src="10.0.0.11", dst="203.0.113.1") / TCP(sport=44000, dport=443, flags="S"),
        t + 600,
    ))

    OUT.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(OUT), packets)
    print(f"wrote {OUT} ({len(packets)} packets)")


if __name__ == "__main__":
    main()
