from phishnet.eml import Email
from phishnet.content import score_content


def _email(text_body="", subject="") -> Email:
    return Email(
        subject=subject, from_header="a@example.com", from_name="", from_address="a@example.com",
        reply_to_header=None, reply_to_address=None, return_path_header=None,
        return_path_address=None, authentication_results=None,
        text_body=text_body, html_body="", attachments=[],
    )


def test_no_pressure_language_no_finding():
    e = _email(text_body="Here is the agenda for tomorrow's meeting.")
    assert score_content(e) == []


def test_single_category_single_hit_is_low_severity():
    e = _email(text_body="Please note this offer expires today.")
    findings = score_content(e)
    assert len(findings) == 1
    assert findings[0].severity == "low"


def test_single_category_multiple_hits_is_medium_severity():
    e = _email(text_body="Act now! This is time-sensitive and expires today.")
    findings = score_content(e)
    assert findings[0].severity == "medium"


def test_multiple_categories_is_high_severity():
    e = _email(text_body=(
        "Act now - your account has been locked due to unusual activity. "
        "Please verify your account immediately."
    ))
    findings = score_content(e)
    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_subject_line_is_included_in_scoring():
    e = _email(subject="Urgent action required", text_body="Please see attached.")
    findings = score_content(e)
    assert len(findings) == 1


def test_case_insensitive_matching():
    e = _email(text_body="ACT NOW before it's too late!")
    findings = score_content(e)
    assert len(findings) == 1
