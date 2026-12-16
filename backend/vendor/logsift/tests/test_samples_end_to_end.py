"""Runs the real detectors against the real (generated) sample log files and checks
both that every crafted scenario fires exactly the alert it's meant to, and that the
benign traffic mixed in alongside it fires nothing - a detector that never alerts is
useless, but one that alerts on everything is worse.
"""
from pathlib import Path

from logsift.detectors import run_auth_detectors, run_web_detectors
from logsift.parsers import load_auth_log, load_web_log

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_auth_log_fires_exactly_the_crafted_scenarios():
    events = load_auth_log(str(SAMPLES / "auth.log"), year=2026)
    alerts = run_auth_detectors(events)
    rules = sorted(a.rule for a in alerts)
    assert rules == sorted([
        "auth.brute_force",
        "auth.success_after_bruteforce",
        "auth.user_enumeration",
        "auth.account_from_many_ips",
    ])

    bf = next(a for a in alerts if a.rule == "auth.brute_force")
    assert bf.source == "203.0.113.10" and bf.count == 6

    enum = next(a for a in alerts if a.rule == "auth.user_enumeration")
    assert enum.source == "198.51.100.20" and enum.count == 5

    many_ips = next(a for a in alerts if a.rule == "auth.account_from_many_ips")
    assert many_ips.source == "bob" and many_ips.count == 3

    # The benign logins (alice/carol/dave on their normal IPs, one stray typo'd
    # failed login) must not have triggered anything by themselves.
    assert not any(a.source in ("198.51.100.2", "198.51.100.3", "198.51.100.4") for a in alerts)


def test_web_log_fires_exactly_the_crafted_scenarios():
    events = load_web_log(str(SAMPLES / "access.log"))
    alerts = run_web_detectors(events)
    rules = sorted(a.rule for a in alerts)
    assert rules == sorted([
        "web.scanner_behavior",
        "web.scanner_behavior",  # both the distinct-paths and the 404-burst scenario
        "web.suspicious_user_agent",
        "web.injection_attempt",
    ])

    scanner_sources = {a.source for a in alerts if a.rule == "web.scanner_behavior"}
    assert scanner_sources == {"192.0.2.50", "192.0.2.60"}

    ua_alert = next(a for a in alerts if a.rule == "web.suspicious_user_agent")
    assert ua_alert.source == "192.0.2.70" and ua_alert.count == 3

    inj_alert = next(a for a in alerts if a.rule == "web.injection_attempt")
    assert inj_alert.source == "192.0.2.80" and inj_alert.count == 3

    # The ordinary browsing traffic (198.51.100.30/31/32 on normal pages) must not
    # have triggered anything.
    assert not any(a.source.startswith("198.51.100.3") for a in alerts)
