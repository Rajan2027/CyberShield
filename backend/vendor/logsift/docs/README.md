# logsift

A small local log analyzer / mini-SIEM: parses SSH auth logs and web server access
logs, applies a handful of well-known detection rules, and reports alerts. Everything
runs on log files you already have - there is no network code anywhere in this
package, and it never connects to anything.

## Install

```bash
cd logsift
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

No third-party dependencies at runtime.

## Quick start

```bash
# Generate the bundled sample logs (synthetic, crafted to trigger every rule once
# alongside plenty of ordinary traffic that should trigger nothing):
cd scripts && python3 gen_samples.py && cd ..

logsift auth samples/auth.log --year 2026
logsift web samples/access.log
logsift report --auth samples/auth.log --web samples/access.log --year 2026 --json
```

Exit code is `2` if any high-severity alert fired, `1` if only medium, `0` otherwise -
handy for CI/cron use.

## Detection rules

### Auth log (`logsift auth <path>`)
Expects Linux syslog-style SSH logs (`/var/log/auth.log`), e.g.:
```
Mar 15 10:08:20 host sshd[1234]: Failed password for root from 203.0.113.10 port 51000 ssh2
```
Syslog timestamps have no year - pass `--year` (defaults to the current year).

| Rule | Fires when |
|---|---|
| `auth.brute_force` | one IP has 5+ failed password attempts within 60s |
| `auth.user_enumeration` | one IP tries 4+ *distinct* invalid usernames within 60s |
| `auth.success_after_bruteforce` | an IP succeeds right after 5+ failed attempts of its own in the preceding 5 minutes |
| `auth.account_from_many_ips` | one account logs in successfully from 3+ different IPs within 10 minutes |

### Web log (`logsift web <path>`)
Expects Combined Log Format (Apache/nginx default), e.g.:
```
203.0.113.5 - - [15/Mar/2026:10:23:41 +0000] "GET /admin HTTP/1.1" 404 162 "-" "sqlmap/1.6"
```

| Rule | Fires when |
|---|---|
| `web.scanner_behavior` | one IP hits 10+ distinct paths, or generates 5+ 404s, within 30s |
| `web.suspicious_user_agent` | a request's User-Agent contains a known scanning tool's name (sqlmap, nikto, nmap, nessus, acunetix, masscan, wpscan, dirbuster, gobuster, nuclei, zgrab) |
| `web.injection_attempt` | a request's path/query contains a SQLi, XSS, or path-traversal-style payload (URL-decoded before matching) |

All thresholds/windows are plain function arguments in `logsift/detectors.py` if you
want to tune them for your own traffic volume.

## Testing

```bash
pip install -e ".[dev]"
cd scripts && python3 gen_samples.py && cd ..
pytest -q
```

See `docs/TESTING.md` for coverage and the bugs/mutation checks found while building
this.

## Known limitations

- Only two log formats are understood (syslog SSH auth logs, Combined Log Format web
  logs) - no Windows Event Log, no JSON-structured logs, no other web server formats.
- Detection is rule-based pattern matching over sliding time windows, the same kind
  of thing a human analyst does by eye - there's no statistical baselining, no
  machine learning, and no correlation across multiple hosts.
- No real geolocation - `auth.account_from_many_ips` is a lightweight stand-in for
  "impossible travel" that looks at *distinct IP count*, not actual geography.
- The scanner-UA list is a short, hand-picked set of well-known tool names, not an
  exhaustive signature database.
