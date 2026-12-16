"""Regression tests for audit findings AR-11, AR-12 and SEC-04."""
import pytest

from backend.agent.policy import (is_allowed_scan_target, validate_capability_payload,
                                  validate_control_plane_url)
from backend.agent.worker import execute_capability


@pytest.mark.parametrize("target", ["10.0.0.5", "192.168.1.9", "172.16.0.1", "127.0.0.1", "::1", "fd00::1"])
def test_legitimate_internal_targets_are_allowed(target):
    assert is_allowed_scan_target(target)


@pytest.mark.parametrize("target", [
    "0.0.0.0", "169.254.169.254", "fe80::1", "240.0.0.1", "192.0.2.5", "198.51.100.7", "203.0.113.9",
    "100.64.0.1", "224.0.0.1", "8.8.8.8", "::ffff:169.254.169.254", "example.com", "", None, 7])
def test_unsafe_or_non_ip_targets_are_rejected(target):
    assert not is_allowed_scan_target(target)


def test_netscan_payload_rejects_metadata_address():
    payload = {"targets": ["169.254.169.254"], "ports": "80", "authorization_ref": "CHG-1001"}
    with pytest.raises(ValueError):
        validate_capability_payload("netscan.scan", payload)


def test_boolean_is_not_accepted_as_integer_limit():
    with pytest.raises(ValueError):
        validate_capability_payload("logsift.analyze", {"source": "local-file", "max_bytes": True})


@pytest.mark.parametrize("url", ["https://cp.example", "http://127.0.0.1:8000", "http://localhost", "http://[::1]:8000"])
def test_control_plane_url_accepts_https_and_exact_loopback(url):
    assert validate_control_plane_url(url)


@pytest.mark.parametrize("url", ["http://127.0.0.1.evil.test", "http://localhostevil.com",
                                 "http://localhost@evil.com", "http://evil.example", "ftp://x", "https://"])
def test_control_plane_url_rejects_lookalikes(url):
    with pytest.raises(ValueError):
        validate_control_plane_url(url)


@pytest.mark.parametrize("job_id", ["abc", "../x", "..%2f..%2fetc", "a/b", "", "3f2b8c1e-5d4a-4e6b-9a7c"])
def test_worker_rejects_non_uuid_job_ids(tmp_path, job_id):
    job = {"job_id": job_id, "capability": "logsift.analyze", "payload": {"source": "local-file", "max_bytes": 1024}}
    with pytest.raises(ValueError, match="Invalid job identifier"):
        execute_capability(job, tmp_path)
