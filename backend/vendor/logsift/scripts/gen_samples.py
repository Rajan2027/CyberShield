"""Generates samples/auth.log and samples/access.log: synthetic log files with a
handful of deliberately crafted attack scenarios (one per detector) mixed in among
plenty of ordinary, benign traffic that should trigger nothing. Fully deterministic -
a fixed base timestamp, no randomness - so tests can assert exact alert counts.

These are synthetic lines written to look like real log output, not captured from any
real system.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAMPLES = HERE.parent / "samples"

BASE = datetime(2026, 3, 15, 10, 0, 0)
HOST = "webhost01"
PID = 1234


def _auth_line(dt: datetime, msg: str) -> str:
    return f"{dt.strftime('%b %e %H:%M:%S')} {HOST} sshd[{PID}]: {msg}"


def gen_auth_log() -> list[str]:
    lines = []
    t = BASE

    # --- benign traffic: a few ordinary successful logins, well separated --------
    for user, ip, offset in [("alice", "198.51.100.2", 0), ("carol", "198.51.100.3", 120),
                              ("dave", "198.51.100.4", 400)]:
        lines.append(_auth_line(t + timedelta(seconds=offset),
                                 f"Accepted password for {user} from {ip} port {50000 + offset} ssh2"))
    # One stray failed login that's below any threshold (a typo, not an attack).
    lines.append(_auth_line(t + timedelta(seconds=15),
                             "Failed password for alice from 198.51.100.2 port 50010 ssh2"))

    # --- scenario 1: brute force from 203.0.113.10 against 'root' ----------------
    bf_ip = "203.0.113.10"
    bf_start = t + timedelta(seconds=500)
    for i in range(6):
        lines.append(_auth_line(bf_start + timedelta(seconds=i * 5),
                                 f"Failed password for root from {bf_ip} port {51000 + i} ssh2"))
    # --- scenario 2 (chained): the brute force eventually succeeds ---------------
    lines.append(_auth_line(bf_start + timedelta(seconds=40),
                             f"Accepted password for root from {bf_ip} port 51050 ssh2"))

    # --- scenario 3: username enumeration from 198.51.100.20 ---------------------
    enum_ip = "198.51.100.20"
    enum_start = t + timedelta(seconds=700)
    for i, user in enumerate(["admin", "test", "oracle", "git", "deploy"]):
        lines.append(_auth_line(enum_start + timedelta(seconds=i * 6),
                                 f"Invalid user {user} from {enum_ip} port {52000 + i}"))

    # --- scenario 4: one account used from several IPs in a short window ---------
    multi_start = t + timedelta(seconds=900)
    for i, ip in enumerate(["203.0.113.21", "203.0.113.22", "203.0.113.23"]):
        lines.append(_auth_line(multi_start + timedelta(seconds=i * 30),
                                 f"Accepted password for bob from {ip} port {53000 + i} ssh2"))

    # --- more benign traffic after everything else -------------------------------
    lines.append(_auth_line(t + timedelta(seconds=1200),
                             "Accepted password for carol from 198.51.100.3 port 53100 ssh2"))

    return lines


def _web_line(dt: datetime, ip: str, method: str, target: str, status: int,
              size: int = 512, referrer: str = "-", ua: str = "Mozilla/5.0 (X11; Linux x86_64)") -> str:
    ts = dt.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{ts}] "{method} {target} HTTP/1.1" {status} {size} "{referrer}" "{ua}"'


def gen_web_log() -> list[str]:
    lines = []
    t = BASE

    # --- benign traffic: a few normal visitors browsing a handful of real pages --
    normal_paths = ["/", "/about", "/products", "/contact", "/favicon.ico"]
    for i in range(8):
        ip = f"198.51.100.{30 + (i % 3)}"
        path = normal_paths[i % len(normal_paths)]
        lines.append(_web_line(t + timedelta(seconds=i * 20), ip, "GET", path, 200))

    # --- scenario 1: scanner hitting many distinct paths fast ---------------------
    scan_ip = "192.0.2.50"
    scan_start = t + timedelta(seconds=600)
    scan_paths = [
        "/admin", "/wp-login.php", "/.env", "/.git/config", "/phpmyadmin",
        "/config.php", "/backup.zip", "/.aws/credentials", "/server-status", "/actuator/health",
        "/api/v1/users",
    ]
    for i, path in enumerate(scan_paths):
        lines.append(_web_line(scan_start + timedelta(seconds=i * 1.5), scan_ip, "GET", path, 404))

    # --- scenario 2: a burst of 404s on a narrower set of paths (path-guessing) --
    guess_ip = "192.0.2.60"
    guess_start = t + timedelta(seconds=700)
    for i in range(6):
        lines.append(_web_line(guess_start + timedelta(seconds=i * 2), guess_ip, "GET",
                                f"/old-page-{i % 2}.html", 404))

    # --- scenario 3: a known scanning tool's user agent ---------------------------
    sqlmap_ip = "192.0.2.70"
    for i in range(3):
        lines.append(_web_line(t + timedelta(seconds=800 + i * 5), sqlmap_ip, "GET",
                                f"/product?id={i}", 200, ua="sqlmap/1.6.12#dev"))

    # --- scenario 4: SQL-injection / XSS payloads in the request -----------------
    inj_ip = "192.0.2.80"
    lines.append(_web_line(t + timedelta(seconds=900), inj_ip, "GET",
                            "/login?user=admin'+OR+'1'='1&pass=x", 200))
    lines.append(_web_line(t + timedelta(seconds=905), inj_ip, "GET",
                            "/search?q=<script>alert(1)</script>", 200))
    lines.append(_web_line(t + timedelta(seconds=910), inj_ip, "GET",
                            "/download?file=../../etc/passwd", 403))

    # --- more benign traffic after everything else --------------------------------
    lines.append(_web_line(t + timedelta(seconds=1200), "198.51.100.31", "GET", "/about", 200))

    return lines


def main() -> None:
    SAMPLES.mkdir(parents=True, exist_ok=True)
    (SAMPLES / "auth.log").write_text("\n".join(gen_auth_log()) + "\n")
    (SAMPLES / "access.log").write_text("\n".join(gen_web_log()) + "\n")
    print(f"wrote {SAMPLES / 'auth.log'}")
    print(f"wrote {SAMPLES / 'access.log'}")


if __name__ == "__main__":
    main()
