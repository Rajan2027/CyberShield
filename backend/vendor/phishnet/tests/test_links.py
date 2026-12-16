from phishnet.eml import Email
from phishnet.links import (
    extract_html_links,
    check_masked_links,
    check_ip_literal_links,
    check_shortened_links,
    check_lookalike_links,
)


def _email(html_body="", text_body="") -> Email:
    return Email(
        subject="", from_header="a@example.com", from_name="", from_address="a@example.com",
        reply_to_header=None, reply_to_address=None, return_path_header=None,
        return_path_address=None, authentication_results=None,
        text_body=text_body, html_body=html_body, attachments=[],
    )


def test_extract_html_links_pairs_href_and_text():
    html = '<a href="https://example.com/path">Click here</a>'
    links = extract_html_links(html)
    assert len(links) == 1
    assert links[0].href == "https://example.com/path"
    assert links[0].anchor_text == "Click here"


def test_extract_multiple_links():
    html = '<a href="https://a.com">A</a> and <a href="https://b.com">B</a>'
    links = extract_html_links(html)
    assert [l.href for l in links] == ["https://a.com", "https://b.com"]


def test_masked_link_detected_when_text_claims_different_domain():
    html = '<a href="http://evil.com/login">paypal.com/login</a>'
    e = _email(html_body=html)
    findings = check_masked_links(e)
    assert len(findings) == 1


def test_masked_link_not_flagged_when_text_matches_href_domain():
    html = '<a href="https://example.com/page">example.com/page</a>'
    e = _email(html_body=html)
    assert check_masked_links(e) == []


def test_masked_link_not_flagged_when_anchor_text_isnt_a_url():
    html = '<a href="https://example.com/page">Click here to read more</a>'
    e = _email(html_body=html)
    assert check_masked_links(e) == []


def test_masked_link_not_flagged_for_real_subdomain():
    html = '<a href="https://secure.example.com/login">example.com/login</a>'
    e = _email(html_body=html)
    assert check_masked_links(e) == []


def test_ip_literal_link_detected():
    e = _email(text_body="Click here: http://192.0.2.50/verify")
    findings = check_ip_literal_links(e)
    assert len(findings) == 1
    assert "192.0.2.50" in findings[0].summary


def test_normal_domain_link_not_flagged_as_ip():
    e = _email(text_body="Visit https://example.com/page")
    assert check_ip_literal_links(e) == []


def test_shortened_link_detected():
    e = _email(text_body="Check this out: https://bit.ly/abc123")
    findings = check_shortened_links(e)
    assert len(findings) == 1
    assert findings[0].severity == "low"


def test_unshortened_link_not_flagged():
    e = _email(text_body="Visit https://example.com/page")
    assert check_shortened_links(e) == []


def test_lookalike_link_detected_in_html():
    html = '<a href="https://paypa1.com/login">click here</a>'
    e = _email(html_body=html)
    findings = check_lookalike_links(e)
    assert len(findings) == 1


def test_lookalike_link_detected_in_plain_text():
    e = _email(text_body="Go to https://paypal-secure-login.com/account now")
    findings = check_lookalike_links(e)
    assert len(findings) == 1


def test_real_brand_link_not_flagged_as_lookalike():
    html = '<a href="https://paypal.com/login">click here</a>'
    e = _email(html_body=html)
    assert check_lookalike_links(e) == []


def test_duplicate_lookalike_links_collapsed_to_one_finding():
    html = ('<a href="https://paypa1.com/a">one</a> '
            '<a href="https://paypa1.com/b">two</a>')
    e = _email(html_body=html)
    findings = check_lookalike_links(e)
    assert len(findings) == 1
