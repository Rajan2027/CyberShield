# Testing

```bash
pip install -e ".[dev]"
pytest -q
```

39 tests, all running real sockets on loopback - no mocking of network behavior.

| File | Covers |
|---|---|
| `test_targets.py` (23) | port-spec parsing (ranges, lists, mixes, dedup) and its rejections (out of range, malformed, huge ranges); host resolution; **the authorization gate** - blocks any non-private target by default, allows it with `--authorized`, never blocks private/loopback targets, and the refusal message names only the offending targets |
| `test_scanner.py` (7) | open vs. closed ports against real listening sockets; banner capture (plain first-line vs. full HTTP head so the `Server:` header survives); banner grabbing can be turned off; mixed open/closed results; results always sorted by port regardless of completion order; the progress callback fires once per port |
| `test_checks.py` (9) | each active probe (FTP anonymous, Redis no-auth) against a real fake server that behaves like the real service, both the vulnerable and the properly-secured response; `--no-active-checks` actually skips those probes; the telnet/port-based checks fire without any probe; findings are severity-sorted |

## Mutation checks

Three checks were deliberately broken to confirm the tests actually catch the bug, then reverted:

| Mutation | Result |
|---|---|
| Authorization gate always passes (`if authorized: → if True:`) | 2 tests failed |
| Redis probe ignores the server's actual response (`return True`) | 1 test failed |
| `connect_ex` return code ignored (treats every port as open) | 2 tests failed |

## Bugs these tests caught while building

- The generic (non-HTTP) banner grabber kept a trailing `\r` because `.strip()` was
  called on the whole buffer before splitting into lines, not on the extracted line
  itself - `test_open_plain_banner_port_captures_first_line` caught it.
- The Redis/FTP active-probe tests initially used random ephemeral ports from a shared
  fixture, so they silently tested nothing (the checks correctly key off the real,
  standard port - 6379, 21 - not a service guess from a banner). Fixed by binding the
  fake servers to the actual ports the checks expect, with a `pytest.skip` if something
  else already owns that port in the test environment.

## What isn't automated

No test actually scans a real external network (that would need a second real host and
explicit permission for it, which isn't something a test suite can arrange for itself).
The `--authorized` override path, the CLI argument parsing end-to-end, and JSON output
formatting are exercised by hand (see the project README) rather than by a test file.
