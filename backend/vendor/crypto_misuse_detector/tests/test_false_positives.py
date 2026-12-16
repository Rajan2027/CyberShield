"""
Regression test for a real false-positive bug caught during development:
bare "key" and "token" are extremely common variable-name substrings for
entirely non-cryptographic purposes (dict/ORM/pagination/cache keys,
lexer/parser tokens), and an earlier version of the hardcoded-key rule
flagged all of them. Fixed by requiring more specific compound terms
(api_key, secret_key, auth_token, etc.) instead of the bare generic word.
This test exists so that fix can't silently regress.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detector.analyzer import analyze_source


def test_generic_key_and_token_names_do_not_false_positive():
    code = '''
key = "username"
sort_key = "created_at"
cache_key = "user:123:profile"
primary_key = "id"
foreign_key = "user_id"
config = {"key": "value"}
for key in my_dict.keys():
    print(key)
sticky_key = "shift"
token = "NEXT"
token_type = "IDENTIFIER"
'''
    findings = analyze_source(code, "test.py")
    assert findings == [], f"expected 0 findings on generic non-crypto names, got {[f.title for f in findings]}"
    print("PASS: test_generic_key_and_token_names_do_not_false_positive")


def test_specific_crypto_key_compounds_still_detected():
    """Confirms the fix didn't overcorrect — genuinely crypto-sounding
    compound names must still be flagged."""
    code = '''
api_key = "sk_live_51Hc8xKJ3nM9pQr2TuVwXyZaBcDeFgHiJkLmNoPq"
secret_key = "my-super-secret-key-value-123"
auth_token = "Bearer-token-abc123xyz789"
'''
    findings = analyze_source(code, "test.py")
    assert len(findings) == 3, f"expected 3 findings for genuinely crypto-sounding names, got {len(findings)}"
    print("PASS: test_specific_crypto_key_compounds_still_detected")


if __name__ == "__main__":
    test_generic_key_and_token_names_do_not_false_positive()
    test_specific_crypto_key_compounds_still_detected()
    print("\nALL FALSE-POSITIVE REGRESSION TESTS PASSED")
