from email.message import EmailMessage

from phishnet.eml import load_eml


def _write_eml(tmp_path, msg: EmailMessage, name="test.eml"):
    p = tmp_path / name
    p.write_bytes(bytes(msg))
    return str(p)


def test_parses_basic_headers(tmp_path):
    msg = EmailMessage()
    msg["Subject"] = "Hello"
    msg["From"] = "Alice <alice@example.com>"
    msg["To"] = "bob@example.com"
    msg.set_content("just text")
    email = load_eml(_write_eml(tmp_path, msg))
    assert email.subject == "Hello"
    assert email.from_name == "Alice"
    assert email.from_address == "alice@example.com"


def test_parses_text_and_html_bodies(tmp_path):
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg.set_content("plain version")
    msg.add_alternative("<p>html version</p>", subtype="html")
    email = load_eml(_write_eml(tmp_path, msg))
    assert "plain version" in email.text_body
    assert "html version" in email.html_body


def test_parses_reply_to_and_return_path(tmp_path):
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg["Reply-To"] = "r@other.com"
    msg["Return-Path"] = "<bounce@other.com>"
    msg.set_content("x")
    email = load_eml(_write_eml(tmp_path, msg))
    assert email.reply_to_address == "r@other.com"
    assert email.return_path_address == "bounce@other.com"


def test_missing_reply_to_and_return_path_are_none(tmp_path):
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg.set_content("x")
    email = load_eml(_write_eml(tmp_path, msg))
    assert email.reply_to_address is None
    assert email.return_path_address is None


def test_attachment_is_extracted_with_filename_and_size(tmp_path):
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg.set_content("x")
    msg.add_attachment(b"hello world", maintype="application", subtype="pdf", filename="report.pdf")
    email = load_eml(_write_eml(tmp_path, msg))
    assert len(email.attachments) == 1
    assert email.attachments[0].filename == "report.pdf"
    assert email.attachments[0].size == len(b"hello world")


def test_authentication_results_header_captured(tmp_path):
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg["Authentication-Results"] = "mx.example.com; spf=pass; dkim=pass"
    msg.set_content("x")
    email = load_eml(_write_eml(tmp_path, msg))
    assert "spf=pass" in email.authentication_results
