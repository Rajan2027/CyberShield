# trafficwatch

A small local network-traffic analyzer: reads a `.pcap` file and flags cleartext
credentials, port scanning, C2-style beaconing, and suspicious DNS lookups.
**There is no live capture anywhere in this package** - it never opens a network
interface, never needs root/raw sockets, and only ever reads a file you already have.

## Install

```bash
cd trafficwatch
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

No third-party dependencies at runtime - the `.pcap` file format and the
Ethernet/IPv4/TCP/UDP/DNS headers inside it are parsed by hand with the standard
library's `struct` module (see `trafficwatch/pcap.py` and `trafficwatch/dns.py`).
`scapy` is only a *dev* dependency, used solely to build the bundled sample capture.

## Quick start

```bash
# Generate the bundled sample capture (synthetic traffic, crafted to trigger every
# rule once alongside plenty of ordinary traffic that should trigger nothing):
pip install -e ".[dev]"
cd scripts && python3 gen_samples.py && cd ..

trafficwatch analyze samples/sample.pcap
trafficwatch analyze samples/sample.pcap --json
```

Exit code is `2` if any high-severity alert fired, `1` if only medium, `0` otherwise.

## Detection rules

| Rule | Fires when |
|---|---|
| `traffic.plaintext_credentials` | an HTTP request carries an `Authorization: Basic` header, a form field named `password`/`passwd`/`pwd`, or an FTP session sends `USER`/`PASS` - all in cleartext |
| `traffic.port_scan` | one source touches 10+ distinct destination ports on one target within 10s |
| `traffic.beaconing` | one source opens 5+ connections to the same destination IP:port at suspiciously regular intervals (interval standard deviation under 10% of the mean) - the hallmark of automated C2 check-ins, not human or bursty-application traffic |
| `traffic.suspicious_dns` | a DNS query's first label is 30+ characters with high character-entropy (possible DNS tunneling/exfiltration), or its TLD is on a small list of throwaway/suspicious TLDs |

All thresholds are plain function arguments in `trafficwatch/detectors.py`.

## Testing

```bash
pip install -e ".[dev]"
cd scripts && python3 gen_samples.py && cd ..
pytest -q
```

See `docs/TESTING.md` for coverage and the mutation checks run while building this.

## Known limitations

- **No TCP stream reassembly.** Each packet's payload is inspected on its own, not
  reassembled across TCP segments - a credential split across two packets won't be
  caught. Real captures of HTTP Basic Auth/FTP logins almost always fit in one
  packet, which is why the detector still works in practice, but this is a real gap
  versus a production tool (which would track full TCP streams).
- **IPv4 only** - no IPv6, no VLAN tags, no tunneling protocols (GRE, VXLAN, etc.).
- **Classic `.pcap` only**, not the newer `.pcapng` format (most tools, including
  Wireshark, can export to classic pcap if needed).
- The suspicious-TLD list and scanner thresholds are small, illustrative, hand-picked
  values for teaching - not a tuned production detection ruleset.
