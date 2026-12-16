"""Dependency-free request metrics in Prometheus text format.

Counters are per process. With several workers, scrape each worker or run a single worker; this is
documented in docs/OPERATIONS.md. Labels use the matched route *template* (never the raw path) so
cardinality stays bounded and identifiers cannot leak into metric labels.
"""
from __future__ import annotations

import threading
from collections import defaultdict

BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
_lock = threading.Lock()
_requests: dict[tuple[str, str, str], int] = defaultdict(int)
_duration_sum: dict[tuple[str, str], float] = defaultdict(float)
_duration_count: dict[tuple[str, str], int] = defaultdict(int)
_buckets: dict[tuple[str, str, float], int] = defaultdict(int)
_in_flight = 0


def _label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def request_started() -> None:
    global _in_flight
    with _lock:
        _in_flight += 1


def request_finished(method: str, route: str, status: int, seconds: float) -> None:
    global _in_flight
    key = (method, route)
    with _lock:
        _in_flight -= 1
        _requests[(method, route, f"{status // 100}xx")] += 1
        _duration_sum[key] += seconds
        _duration_count[key] += 1
        for bound in BUCKETS:
            if seconds <= bound:
                _buckets[(method, route, bound)] += 1


def reset() -> None:
    global _in_flight
    with _lock:
        for store in (_requests, _duration_sum, _duration_count, _buckets):
            store.clear()
        _in_flight = 0


def render() -> str:
    lines = ["# HELP cybershield_http_requests_total HTTP requests by method, route template and status class.",
             "# TYPE cybershield_http_requests_total counter"]
    with _lock:
        for (method, route, klass), value in sorted(_requests.items()):
            lines.append(f'cybershield_http_requests_total{{method="{_label(method)}",route="{_label(route)}",status="{klass}"}} {value}')
        lines += ["# HELP cybershield_http_request_duration_seconds Request latency.",
                  "# TYPE cybershield_http_request_duration_seconds histogram"]
        for (method, route), count in sorted(_duration_count.items()):
            base = f'method="{_label(method)}",route="{_label(route)}"'
            for bound in BUCKETS:
                lines.append(f'cybershield_http_request_duration_seconds_bucket{{{base},le="{bound}"}} {_buckets.get((method, route, bound), 0)}')
            lines.append(f'cybershield_http_request_duration_seconds_bucket{{{base},le="+Inf"}} {count}')
            lines.append(f'cybershield_http_request_duration_seconds_sum{{{base}}} {_duration_sum[(method, route)]:.6f}')
            lines.append(f'cybershield_http_request_duration_seconds_count{{{base}}} {count}')
        lines += ["# HELP cybershield_http_requests_in_flight Requests currently being served.",
                  "# TYPE cybershield_http_requests_in_flight gauge",
                  f"cybershield_http_requests_in_flight {_in_flight}"]
    return "\n".join(lines) + "\n"
