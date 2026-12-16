"""trafficwatch - a small local network-traffic analyzer.

Reads a .pcap file (no live capture - this package never touches a network
interface), parses Ethernet/IPv4/TCP/UDP/DNS headers itself with no third-party
dependency, and applies a handful of detection rules for cleartext credentials,
port scanning, C2-style beaconing, and suspicious DNS queries.
"""

__version__ = "1.0.0"
