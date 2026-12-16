# netscan

A small TCP connect-scan and banner-grab tool with a handful of explainable misconfig
checks (anonymous FTP, auth-free Redis/MongoDB, Docker's unencrypted API port, telnet,
RDP/VNC exposure, server-version disclosure). Built for scanning your own network, not
as a stealth or evasion tool - it does full TCP handshakes, which is exactly as visible
as any ordinary connection.

## The rule

**Only scan hosts you own or have explicit written permission to test.** Port-scanning a
system without authorization is treated like trying every door on a building that isn't
yours - illegal in most places even if you don't get in anywhere, regardless of intent.

This tool enforces that mechanically, not just by asking nicely: it refuses to scan any
target outside RFC 1918 private ranges or loopback unless you pass `--authorized`, which
is you explicitly confirming you have permission for that specific target. There is no
way to skip this check other than passing it.

## Install

```bash
cd netscan
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
```

No third-party dependencies - everything is Python's standard library (`socket`,
`ssl`, `concurrent.futures`).

## Use

```bash
netscan 192.168.1.1                          # top ~40 common ports on your router
netscan 192.168.1.1 --ports 1-1024           # a full low-port scan
netscan 192.168.1.1 192.168.1.2 --ports 22,80,443
netscan 203.0.113.5 --authorized --ports top # a host outside your LAN you have permission for
netscan 127.0.0.1 --json > scan.json         # machine-readable output
```

Useful flags:

| Flag | Effect |
|---|---|
| `--ports` | `top` (default, ~40 common ports), a range (`1-1024`), a list (`22,80,443`), or a mix |
| `--timeout` | per-port connect timeout in seconds (default 1.0 - raise it on slow/distant networks) |
| `--workers` | concurrent connection attempts (default 100 - lower it to go gentler on the target) |
| `--no-banners` | skip reading service banners (faster, less information) |
| `--no-active-checks` | don't send the extra read-only probes used to confirm FTP/Redis/MongoDB auth findings - checks that only need the banner still run |
| `--authorized` | required to scan anything outside your private network |
| `--json` | machine-readable output instead of the text report |

Exit code is `1` if any high-severity finding was reported, `0` otherwise (`2` for a
usage error) - handy for scripting ("alert if this check fails").

## What the misconfig checks actually do

Every check either looks only at information the scan already gathered (a banner), or
makes one additional, read-only protocol handshake to *confirm* a specific finding
rather than guessing from a port number alone:

- **FTP anonymous login**: sends `USER anonymous` / `PASS anonymous@example.com` and
  checks for a real "230 logged in" response.
- **Redis without auth**: sends `PING`, checks for `+PONG` (a server requiring auth
  responds with a `NOAUTH` error instead).
- **MongoDB without auth**: sends a minimal `isMaster` handshake query and checks for a
  structured reply.
- **Docker API (2375), telnet (23), RDP (3389), VNC (5900), Elasticsearch (9200),
  Memcached (11211)**: flagged as findings just for being open, since these are
  dangerous-by-default or plaintext-by-protocol regardless of further probing.
- **Server header disclosure**: reads the `Server:` line from an HTTP response, if any.

None of this is exploitation - nothing here logs in, writes data, or changes anything on
the target. It's read-only reconnaissance, same as what any ordinary client does when it
connects.

## Testing

```bash
pip install -e ".[dev]"
pytest -q
```

Tests run real TCP servers on loopback (no mocked sockets), so they prove actual network
behavior. See `docs/TESTING.md` for coverage and the mutation checks run against it.

## Known limitations

- TCP connect scans only - no UDP, no SYN/stealth scanning (needs raw sockets and
  root, and stealth has no place in a tool meant for your own network anyway).
- The "top ports" list and the OS/service fingerprint database are small and curated by
  hand, not the thousands-of-entries databases a tool like nmap ships with.
- No OS fingerprinting, no scriptable NSE-style plugin system.
- IPv6 targets aren't supported (ports/targets parsing assumes IPv4).
