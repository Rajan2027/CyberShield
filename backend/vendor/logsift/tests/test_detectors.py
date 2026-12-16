from datetime import datetime, timedelta

from logsift.detectors import (
    detect_brute_force,
    detect_user_enumeration,
    detect_successful_after_failures,
    detect_account_from_many_ips,
    detect_scanner_behavior,
    detect_suspicious_user_agent,
    detect_injection_attempts,
)
from logsift.parsers import AuthEvent, WebEvent

T0 = datetime(2026, 1, 1, 0, 0, 0)


def auth_ev(offset_s, event_type, ip="203.0.113.10", username="root", port=1):
    return AuthEvent(timestamp=T0 + timedelta(seconds=offset_s), host="h", ip=ip,
                      event_type=event_type, username=username, port=port, raw_line=f"line@{offset_s}")


def web_ev(offset_s, ip="192.0.2.1", path="/", status=200, ua="Mozilla/5.0", query=""):
    return WebEvent(timestamp=T0 + timedelta(seconds=offset_s), ip=ip, method="GET", path=path,
                     query=query, protocol="HTTP/1.1", status=status, size=100, referrer="-",
                     user_agent=ua, raw_line=f"line@{offset_s}")


# ------------------------------------------------------------------- brute force ---
def test_brute_force_fires_at_threshold():
    events = [auth_ev(i * 5, "failed") for i in range(5)]
    alerts = detect_brute_force(events, threshold=5, window=timedelta(seconds=60))
    assert len(alerts) == 1
    assert alerts[0].count == 5
    assert alerts[0].source == "203.0.113.10"


def test_brute_force_does_not_fire_below_threshold():
    events = [auth_ev(i * 5, "failed") for i in range(4)]
    assert detect_brute_force(events, threshold=5, window=timedelta(seconds=60)) == []


def test_brute_force_does_not_fire_when_spread_outside_window():
    # Same 5 failures, but each one minute apart - never a burst within the window.
    events = [auth_ev(i * 65, "failed") for i in range(5)]
    assert detect_brute_force(events, threshold=5, window=timedelta(seconds=60)) == []


def test_brute_force_ignores_accepted_events():
    events = [auth_ev(i * 5, "accepted") for i in range(5)]
    assert detect_brute_force(events, threshold=5, window=timedelta(seconds=60)) == []


def test_brute_force_separates_different_ips():
    events = [auth_ev(i * 5, "failed", ip="1.1.1.1") for i in range(3)] + \
             [auth_ev(i * 5, "failed", ip="2.2.2.2") for i in range(3)]
    # 3 from each IP, threshold 5 - neither IP alone reaches it.
    assert detect_brute_force(events, threshold=5, window=timedelta(seconds=60)) == []


# -------------------------------------------------------------- user enumeration ---
def test_user_enumeration_fires_on_distinct_usernames():
    events = [auth_ev(i * 5, "invalid_user", username=f"user{i}") for i in range(4)]
    alerts = detect_user_enumeration(events, threshold=4, window=timedelta(seconds=60))
    assert len(alerts) == 1
    assert alerts[0].count == 4


def test_user_enumeration_does_not_count_repeats_of_same_username():
    # Same username 10 times isn't enumeration - it's (at most) a brute force.
    events = [auth_ev(i * 5, "invalid_user", username="admin") for i in range(10)]
    assert detect_user_enumeration(events, threshold=4, window=timedelta(seconds=60)) == []


# ---------------------------------------------------------- success after bruteforce
def test_success_after_failures_fires():
    events = [auth_ev(i * 5, "failed", ip="9.9.9.9") for i in range(5)]
    events.append(auth_ev(30, "accepted", ip="9.9.9.9", username="root"))
    alerts = detect_successful_after_failures(events, threshold=5, lookback=timedelta(minutes=5))
    assert len(alerts) == 1
    assert alerts[0].source == "9.9.9.9"


def test_success_after_failures_does_not_fire_with_too_few_failures():
    events = [auth_ev(i * 5, "failed", ip="9.9.9.9") for i in range(3)]
    events.append(auth_ev(30, "accepted", ip="9.9.9.9", username="root"))
    assert detect_successful_after_failures(events, threshold=5, lookback=timedelta(minutes=5)) == []


def test_success_after_failures_requires_failures_before_not_after():
    events = [auth_ev(0, "accepted", ip="9.9.9.9", username="root")]
    events += [auth_ev(5 + i * 5, "failed", ip="9.9.9.9") for i in range(5)]
    # The failures all happen AFTER the success - should not count toward it.
    assert detect_successful_after_failures(events, threshold=5, lookback=timedelta(minutes=5)) == []


def test_success_after_failures_respects_lookback_window():
    events = [auth_ev(i * 5, "failed", ip="9.9.9.9") for i in range(5)]
    events.append(auth_ev(10_000, "accepted", ip="9.9.9.9", username="root"))  # way later
    assert detect_successful_after_failures(events, threshold=5, lookback=timedelta(minutes=5)) == []


# ------------------------------------------------------------ account_from_many_ips
def test_account_from_many_ips_fires():
    events = [auth_ev(i * 30, "accepted", ip=f"10.0.0.{i}", username="bob") for i in range(3)]
    alerts = detect_account_from_many_ips(events, threshold=3, window=timedelta(minutes=10))
    assert len(alerts) == 1
    assert alerts[0].source == "bob"


def test_account_from_many_ips_ignores_same_ip_reused():
    events = [auth_ev(i * 30, "accepted", ip="10.0.0.1", username="bob") for i in range(5)]
    assert detect_account_from_many_ips(events, threshold=3, window=timedelta(minutes=10)) == []


# ------------------------------------------------------------------- scanner web ---
def test_scanner_behavior_fires_on_many_distinct_paths():
    events = [web_ev(i, path=f"/p{i}") for i in range(10)]
    alerts = detect_scanner_behavior(events, path_threshold=10, notfound_threshold=5, window=timedelta(seconds=30))
    assert len(alerts) == 1
    assert alerts[0].count == 10


def test_scanner_behavior_fires_on_404_burst_with_few_distinct_paths():
    events = [web_ev(i * 2, path="/x", status=404) for i in range(5)]
    alerts = detect_scanner_behavior(events, path_threshold=10, notfound_threshold=5, window=timedelta(seconds=30))
    assert len(alerts) == 1


def test_scanner_behavior_does_not_fire_on_normal_browsing():
    events = [web_ev(i * 20, path=f"/page{i % 3}", status=200) for i in range(6)]
    assert detect_scanner_behavior(events, path_threshold=10, notfound_threshold=5, window=timedelta(seconds=30)) == []


# -------------------------------------------------------------- suspicious agent ---
def test_suspicious_user_agent_detects_known_tool():
    events = [web_ev(i, ua="sqlmap/1.6") for i in range(2)]
    alerts = detect_suspicious_user_agent(events)
    assert len(alerts) == 1
    assert alerts[0].count == 2


def test_suspicious_user_agent_ignores_normal_browsers():
    events = [web_ev(i, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)") for i in range(5)]
    assert detect_suspicious_user_agent(events) == []


def test_suspicious_user_agent_does_not_false_positive_on_substring_of_normal_ua():
    # "curl" isn't in the scanner list; make sure a normal-looking UA with
    # unrelated words doesn't accidentally match any pattern.
    events = [web_ev(0, ua="Mozilla/5.0 (compatible; Googlebot/2.1)")]
    assert detect_suspicious_user_agent(events) == []


# -------------------------------------------------------------- injection attempts
def test_injection_attempt_detects_sqli():
    events = [web_ev(0, path="/login", query="user=admin' OR '1'='1")]
    alerts = detect_injection_attempts(events)
    assert len(alerts) == 1


def test_injection_attempt_detects_url_encoded_sqli():
    events = [web_ev(0, path="/login", query="user=admin'+OR+'1'='1")]
    alerts = detect_injection_attempts(events)
    assert len(alerts) == 1


def test_injection_attempt_detects_xss():
    events = [web_ev(0, path="/search", query="q=<script>alert(1)</script>")]
    assert len(detect_injection_attempts(events)) == 1


def test_injection_attempt_detects_path_traversal():
    events = [web_ev(0, path="/download", query="file=../../etc/passwd")]
    assert len(detect_injection_attempts(events)) == 1


def test_injection_attempt_ignores_normal_queries():
    events = [web_ev(0, path="/search", query="q=best+pizza+recipe")]
    assert detect_injection_attempts(events) == []


def test_brute_force_does_not_chain_a_long_slow_burst():
    # Each adjacent gap is below 60s, but the full run spans 4 minutes.
    events = [auth_ev(i * 50, "failed") for i in range(5)]
    assert detect_brute_force(events, threshold=5, window=timedelta(seconds=60)) == []


def test_success_after_failures_correlates_same_username_only():
    events = [auth_ev(i * 5, "failed", username="alice") for i in range(5)]
    events.append(auth_ev(30, "accepted", username="bob"))
    assert detect_successful_after_failures(events, threshold=5, lookback=timedelta(minutes=5)) == []


def test_sliding_window_detects_qualifying_window_that_overlaps_prior_window():
    # The first anchor has only two events in its 60s window; the next anchor has four.
    events = [auth_ev(t, "failed") for t in (0, 40, 70, 80, 90)]
    alerts = detect_brute_force(events, threshold=4, window=timedelta(seconds=60))
    assert len(alerts) == 1
    assert alerts[0].count == 4
