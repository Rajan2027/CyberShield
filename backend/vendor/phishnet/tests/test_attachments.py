from phishnet.eml import Email, Attachment
from phishnet.attachments import check_attachments


def _email(attachments) -> Email:
    return Email(
        subject="", from_header="a@example.com", from_name="", from_address="a@example.com",
        reply_to_header=None, reply_to_address=None, return_path_header=None,
        return_path_address=None, authentication_results=None,
        text_body="", html_body="", attachments=attachments,
    )


def _att(filename, content_type="application/octet-stream", size=100):
    return Attachment(filename=filename, content_type=content_type, size=size)


def test_dangerous_extension_flagged():
    e = _email([_att("setup.exe")])
    findings = check_attachments(e)
    assert len(findings) == 1
    assert findings[0].check == "attachment.dangerous_extension"
    assert findings[0].severity == "high"


def test_double_extension_flagged_instead_of_dangerous_extension():
    e = _email([_att("invoice.pdf.exe")])
    findings = check_attachments(e)
    assert len(findings) == 1
    assert findings[0].check == "attachment.double_extension"


def test_macro_enabled_document_flagged_medium():
    e = _email([_att("payroll.docm")])
    findings = check_attachments(e)
    assert findings[0].check == "attachment.macro_enabled_document"
    assert findings[0].severity == "medium"


def test_ordinary_pdf_not_flagged():
    e = _email([_att("report.pdf")])
    assert check_attachments(e) == []


def test_ordinary_image_not_flagged():
    e = _email([_att("photo.jpg")])
    assert check_attachments(e) == []


def test_no_attachments_no_findings():
    e = _email([])
    assert check_attachments(e) == []


def test_multiple_attachments_each_checked():
    e = _email([_att("report.pdf"), _att("installer.exe"), _att("macro.xlsm")])
    findings = check_attachments(e)
    assert len(findings) == 2  # the pdf produces nothing


def test_filename_with_no_extension_not_crashed():
    e = _email([_att("README")])
    assert check_attachments(e) == []
