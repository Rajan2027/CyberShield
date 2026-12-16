"""Runs the real pcap parser and real detectors against the real (generated) sample
capture and checks that every crafted scenario fires exactly the alert it's meant to,
and that the benign traffic mixed in alongside it fires nothing.
"""
from pathlib import Path

from trafficwatch.detectors import run_all_detectors
from trafficwatch.pcap import read_pcap

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "sample.pcap"


def test_sample_capture_fires_exactly_the_crafted_scenarios():
    packets = read_pcap(str(SAMPLE))
    assert len(packets) > 0
    alerts = run_all_detectors(packets)

    rules = sorted(a.rule for a in alerts)
    assert rules == sorted([
        "traffic.plaintext_credentials",  # HTTP Basic Auth
        "traffic.plaintext_credentials",  # FTP USER/PASS
        "traffic.port_scan",
        "traffic.beaconing",
        "traffic.suspicious_dns",
    ])

    creds_sources = {a.source for a in alerts if a.rule == "traffic.plaintext_credentials"}
    assert creds_sources == {"10.0.0.30", "10.0.0.31"}

    scan = next(a for a in alerts if a.rule == "traffic.port_scan")
    assert scan.source == "198.51.100.77" and scan.count == 12

    beacon = next(a for a in alerts if a.rule == "traffic.beaconing")
    assert beacon.source == "10.0.0.60" and beacon.count == 6

    dns_alert = next(a for a in alerts if a.rule == "traffic.suspicious_dns")
    assert dns_alert.source == "10.0.0.70" and dns_alert.count == 2

    # None of the benign traffic (ordinary HTTPS connections / normal DNS lookups)
    # should have triggered anything.
    benign_sources = {"10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14", "10.0.0.20"}
    assert not any(a.source in benign_sources for a in alerts)
