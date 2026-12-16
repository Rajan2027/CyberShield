# Testing

```bash
pip install -e ".[dev]"
cd scripts && python3 gen_samples.py && cd ..
pytest -q
```

39 tests, no mocking - real binary pcap bytes (hand-built with `struct`, or via the
bundled scapy-based generator for the full sample capture), parsed by this project's
own pcap/DNS code, run through the real detectors.

| File | Covers |
|---|---|
| `test_pcap.py` (6) | parsing a hand-built pcap byte-for-byte (global header + one TCP packet record); rejecting a bad magic number and a too-short file; rejecting a truncated packet record instead of silently returning partial data; skipping non-IPv4 frames without erroring; packet order/timestamps preserved across multiple records |
| `test_dns.py` (6) | parsing a simple and a multi-label QNAME; `None` on a too-short payload, a zero QDCOUNT, a compression pointer (invalid in a fresh query), and a label with no terminating zero byte |
| `test_detectors.py` (19) | every rule's positive case and its specific "not this" case - HTTPS/encrypted-looking payloads and a password-free JSON body don't trigger `plaintext_credentials`; a scan below threshold, spread outside the window, confined to one port, or split across two destination hosts doesn't trigger `port_scan`; irregular human-like intervals and non-SYN packets don't trigger `beaconing`; ordinary domains and a short label with a "bad" TLD-adjacent name don't trigger `suspicious_dns` |
| `test_samples_end_to_end.py` (1) | runs the real detectors against the full generated sample capture and asserts **exactly** the five crafted scenarios fire - no more, no fewer - and none of the benign traffic does |
| `test_report_and_cli.py` (6) | severity sorting; text/JSON formatting; the CLI's exit codes (0/1/2) via real subprocess calls against both the sample capture and a hand-built benign-only one |

## Mutation checks

Three mutations were deliberately introduced, confirmed to fail tests, then reverted:

| Mutation | Result |
|---|---|
| `port_scan`'s threshold check changed from `>=` to `>` (off-by-one) | 1 test failed |
| `beaconing`'s regularity check inverted (`>=` instead of `<=`) - would flag *irregular* traffic as beaconing and miss regular traffic entirely | 2 tests failed (one for each direction of the bug) |
| HTTP Basic Auth detection short-circuited to never match | 1 test failed |

## What isn't automated

- The generator script (`scripts/gen_samples.py`) depends on `scapy` to build the
  sample `.pcap`; the trafficwatch package itself never imports `scapy` and is
  tested with hand-built raw bytes in `test_pcap.py`/`test_dns.py` precisely so the
  core parsing logic has no dependency on (or blind trust in) the library used to
  generate test fixtures.
- TCP stream reassembly isn't implemented (see the README's limitations), so there's
  nothing to test there - the per-packet payload matching is what's covered.
