"""
Rule-by-rule tests against the real vulnerable_crypto.py sample, plus a
false-positive check against the real secure_crypto.py counterpart.
Using genuine files (not strings embedded in the test) keeps the samples
realistic and reusable as documentation of what each rule catches.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detector.analyzer import analyze_file

SAMPLES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "test_samples")


def _vulnerable_findings():
    return analyze_file(os.path.join(SAMPLES_DIR, "vulnerable_crypto.py"))


def test_weak_hash_detected():
    findings = [f for f in _vulnerable_findings() if f.rule_id == "weak-hash"]
    assert len(findings) == 1
    assert "MD5" in findings[0].title
    print("PASS: test_weak_hash_detected")


def test_insecure_random_detected():
    findings = [f for f in _vulnerable_findings() if f.rule_id == "insecure-random"]
    assert len(findings) == 1
    assert "secret_token" in findings[0].title
    print("PASS: test_insecure_random_detected")


def test_hardcoded_key_detected():
    findings = [f for f in _vulnerable_findings() if f.rule_id == "hardcoded-key"]
    assert len(findings) == 1
    assert findings[0].severity.value == "CRITICAL"
    assert "api_key" in findings[0].title
    print("PASS: test_hardcoded_key_detected")


def test_hardcoded_iv_detected():
    findings = [f for f in _vulnerable_findings() if f.rule_id == "hardcoded-iv"]
    assert len(findings) == 1
    assert "encryption_iv" in findings[0].title
    print("PASS: test_hardcoded_iv_detected")


def test_ecb_mode_detected_twice():
    """Both the pure-ECB function and the DES-in-ECB-mode function use
    MODE_ECB, so this rule should fire twice."""
    findings = [f for f in _vulnerable_findings() if f.rule_id == "ecb-mode"]
    assert len(findings) == 2, f"expected 2 ecb-mode findings, got {len(findings)}"
    print("PASS: test_ecb_mode_detected_twice")


def test_weak_cipher_detected_for_each_algorithm():
    findings = [f for f in _vulnerable_findings() if f.rule_id == "weak-cipher"]
    algos_flagged = {f.title.split("(")[-1].rstrip(")") for f in findings}
    assert algos_flagged == {"DES", "ARC4", "TripleDES"}, f"expected DES/ARC4/TripleDES, got {algos_flagged}"
    print("PASS: test_weak_cipher_detected_for_each_algorithm")


def test_tls_verification_disabled_detected_three_ways():
    """requests verify=False, ctx.check_hostname=False, and
    ctx.verify_mode=CERT_NONE are three different code patterns that all
    mean the same thing — all three should be caught."""
    findings = [f for f in _vulnerable_findings() if f.rule_id == "tls-verification-disabled"]
    assert len(findings) == 3, f"expected 3 tls-verification-disabled findings, got {len(findings)}"
    print("PASS: test_tls_verification_disabled_detected_three_ways")


def test_weak_key_size_detected():
    findings = [f for f in _vulnerable_findings() if f.rule_id == "weak-key-size"]
    assert len(findings) == 1
    assert "1024" in findings[0].title
    print("PASS: test_weak_key_size_detected")


def test_total_vulnerable_finding_count():
    """Pins the total count so a future change that silently breaks a rule
    (reducing coverage) or silently over-fires (false positives creeping
    in) gets caught even if no other single test happens to catch it."""
    findings = _vulnerable_findings()
    assert len(findings) == 13, f"expected 13 total findings, got {len(findings)}"
    print("PASS: test_total_vulnerable_finding_count")


def test_secure_sample_has_only_the_documented_residual_finding():
    """The secure sample is deliberately NOT zero-findings: it includes one
    intentional legitimate-non-security use of MD5 (a cache key), which
    this tool cannot distinguish from a security use by static analysis
    alone — it's documented in the sample file as an expected, accepted
    finding, not a bug. Every OTHER fixed pattern must produce zero
    findings."""
    findings = analyze_file(os.path.join(SAMPLES_DIR, "secure_crypto.py"))
    assert len(findings) == 1, f"expected exactly 1 residual finding (documented MD5-for-cache-key case), got {len(findings)}"
    assert findings[0].rule_id == "weak-hash"
    assert findings[0].line == 66
    print("PASS: test_secure_sample_has_only_the_documented_residual_finding")


if __name__ == "__main__":
    test_weak_hash_detected()
    test_insecure_random_detected()
    test_hardcoded_key_detected()
    test_hardcoded_iv_detected()
    test_ecb_mode_detected_twice()
    test_weak_cipher_detected_for_each_algorithm()
    test_tls_verification_disabled_detected_three_ways()
    test_weak_key_size_detected()
    test_total_vulnerable_finding_count()
    test_secure_sample_has_only_the_documented_residual_finding()
    print("\nALL RULE TESTS PASSED")
