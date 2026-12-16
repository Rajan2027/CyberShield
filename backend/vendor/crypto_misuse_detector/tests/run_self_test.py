"""Runs every test suite and a full end-to-end CLI pipeline check."""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import test_rules
import test_false_positives

from detector.engine import scan_paths
from detector.report import to_html, to_json

SAMPLES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "test_samples")


def test_end_to_end_directory_scan():
    result = scan_paths([SAMPLES_DIR])
    assert result["stats"]["files_scanned"] == 2
    assert result["stats"]["total_findings"] == 14  # 13 vulnerable + 1 documented residual
    assert result["errors"] == []

    html = to_html(result["findings"], result["stats"], result["errors"])
    assert "<html" in html and "Crypto Misuse Scan Report" in html

    json_str = to_json(result["findings"], result["stats"], result["errors"])
    import json
    parsed = json.loads(json_str)
    assert parsed["stats"]["total_findings"] == 14

    print("PASS: test_end_to_end_directory_scan (HTML + JSON both render correctly)")


def test_syntax_error_file_is_skipped_gracefully():
    import tempfile
    with tempfile.TemporaryDirectory() as tmpdir:
        bad_file = os.path.join(tmpdir, "broken.py")
        with open(bad_file, "w") as f:
            f.write("def broken(:\n    this is not valid python")
        good_file = os.path.join(tmpdir, "fine.py")
        with open(good_file, "w") as f:
            f.write("x = 1\n")

        result = scan_paths([tmpdir])
        assert result["stats"]["files_scanned"] == 1, "only the valid file should be counted as scanned"
        assert len(result["errors"]) == 1
        assert "broken.py" in result["errors"][0]
    print("PASS: test_syntax_error_file_is_skipped_gracefully")


def main():
    print("=== Rule tests ===")
    test_rules.test_weak_hash_detected()
    test_rules.test_insecure_random_detected()
    test_rules.test_hardcoded_key_detected()
    test_rules.test_hardcoded_iv_detected()
    test_rules.test_ecb_mode_detected_twice()
    test_rules.test_weak_cipher_detected_for_each_algorithm()
    test_rules.test_tls_verification_disabled_detected_three_ways()
    test_rules.test_weak_key_size_detected()
    test_rules.test_total_vulnerable_finding_count()
    test_rules.test_secure_sample_has_only_the_documented_residual_finding()

    print("\n=== False-positive regression tests ===")
    test_false_positives.test_generic_key_and_token_names_do_not_false_positive()
    test_false_positives.test_specific_crypto_key_compounds_still_detected()

    print("\n=== End-to-end tests ===")
    test_end_to_end_directory_scan()
    test_syntax_error_file_is_skipped_gracefully()

    print("\nALL SELF-TESTS PASSED")


if __name__ == "__main__":
    main()
