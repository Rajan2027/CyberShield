from phishnet.eml import Email
from phishnet.headers import (
    check_display_name_lookalike,
    check_from_domain_lookalike,
    check_reply_to_mismatch,
    check_return_path_mismatch,
    check_authentication_results,
)


def _email(**overrides) -> Email:
    base = dict(
        subject="", from_header="a@example.com", from_name="", from_address="a@example.com",
        reply_to_header=None, reply_to_address=None, return_path_header=None,
        return_path_address=None, authentication_results=None, text_body="", html_body="",
        attachments=[],
    )
    base.update(overrides)
    return Email(**base)


def test_display_name_brand_mismatch_detected():
    e = _email(from_name="PayPal Support", from_address="security@totally-unrelated.com",
               from_header="PayPal Support <security@totally-unrelated.com>")
    findings = check_display_name_lookalike(e)
    assert len(findings) == 1


def test_display_name_matching_real_domain_not_flagged():
    e = _email(from_name="PayPal", from_address="service@paypal.com",
                from_header="PayPal <service@paypal.com>")
    assert check_display_name_lookalike(e) == []


def test_display_name_matching_real_subdomain_not_flagged():
    e = _email(from_name="PayPal", from_address="service@mail.paypal.com",
                from_header="PayPal <service@mail.paypal.com>")
    assert check_display_name_lookalike(e) == []


def test_display_name_with_no_brand_mention_not_flagged():
    e = _email(from_name="Acme Corp", from_address="hello@acmecorp.example",
                from_header="Acme Corp <hello@acmecorp.example>")
    assert check_display_name_lookalike(e) == []


def test_from_domain_lookalike_detected():
    e = _email(from_address="security@paypa1.com")
    findings = check_from_domain_lookalike(e)
    assert len(findings) == 1


def test_from_domain_real_not_flagged():
    e = _email(from_address="service@paypal.com")
    assert check_from_domain_lookalike(e) == []


def test_reply_to_different_domain_flagged():
    e = _email(from_address="a@example.com", reply_to_address="r@other.com")
    findings = check_reply_to_mismatch(e)
    assert len(findings) == 1
    assert findings[0].severity == "medium"


def test_reply_to_same_domain_not_flagged():
    e = _email(from_address="a@example.com", reply_to_address="billing@example.com")
    assert check_reply_to_mismatch(e) == []


def test_reply_to_subdomain_not_flagged():
    e = _email(from_address="a@mail.example.com", reply_to_address="r@example.com")
    assert check_reply_to_mismatch(e) == []


def test_no_reply_to_header_no_finding():
    e = _email(from_address="a@example.com", reply_to_address=None)
    assert check_reply_to_mismatch(e) == []


def test_return_path_mismatch_flagged_low_severity():
    e = _email(from_address="a@example.com", return_path_address="bounce@other.com")
    findings = check_return_path_mismatch(e)
    assert len(findings) == 1
    assert findings[0].severity == "low"


def test_return_path_same_domain_not_flagged():
    e = _email(from_address="a@example.com", return_path_address="bounce@example.com")
    assert check_return_path_mismatch(e) == []


def test_authentication_spf_fail_flagged_high():
    e = _email(authentication_results="mx.example.com; spf=fail smtp.mailfrom=x.com")
    findings = check_authentication_results(e)
    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_authentication_softfail_flagged_medium():
    e = _email(authentication_results="mx.example.com; spf=softfail smtp.mailfrom=x.com")
    findings = check_authentication_results(e)
    assert findings[0].severity == "medium"


def test_authentication_all_pass_not_flagged():
    e = _email(authentication_results="mx.example.com; spf=pass; dkim=pass; dmarc=pass")
    assert check_authentication_results(e) == []


def test_authentication_multiple_failures_each_flagged():
    e = _email(authentication_results="mx.example.com; spf=fail; dkim=fail; dmarc=pass")
    findings = check_authentication_results(e)
    assert len(findings) == 2


def test_no_authentication_header_no_finding():
    e = _email(authentication_results=None)
    assert check_authentication_results(e) == []
