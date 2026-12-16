"""Generates samples/phishing_example.eml and samples/benign_example.eml using only
Python's standard library `email` module - deterministic, byte-for-byte reproducible
on every run. Both are entirely synthetic, written for this project; neither is a
real captured email.
"""
from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAMPLES = HERE.parent / "samples"


def _build_phishing_email() -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = "Urgent: Your account will be suspended - verify now"
    msg["From"] = "PayPal Support <security@paypa1-support.com>"
    msg["To"] = "victim@example.com"
    msg["Reply-To"] = "reply@totally-different-domain.ru"
    msg["Authentication-Results"] = "mx.example.com; spf=fail smtp.mailfrom=paypa1-support.com; dkim=fail; dmarc=fail"

    text_body = (
        "Dear Customer,\n\n"
        "We have detected unusual activity on your account. Your account will be "
        "suspended within 24 hours unless you verify your account immediately.\n\n"
        "Please click here to verify your account: http://192.0.2.50/verify\n\n"
        "Act now to avoid permanent suspension.\n\n"
        "PayPal Security Team\n"
    )
    html_body = (
        "<html><body>"
        "<p>Dear Customer,</p>"
        "<p>We have detected unusual activity on your account. Your account will be "
        "suspended within 24 hours unless you verify your account immediately.</p>"
        '<p><a href="http://paypa1-support.com/verify-login">paypal.com/verify</a></p>'
        "<p>Act now to avoid permanent suspension.</p>"
        "<p>PayPal Security Team</p>"
        "</body></html>"
    )
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")
    msg.add_attachment(
        b"MZ\x90\x00\x03\x00\x00\x00fake-binary-content-for-testing",
        maintype="application",
        subtype="octet-stream",
        filename="invoice.pdf.exe",
    )
    return msg


def _build_benign_email() -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = "Your monthly newsletter from Acme Corp"
    msg["From"] = "Acme Corp Newsletter <newsletter@acmecorp.example>"
    msg["To"] = "subscriber@example.com"
    msg["Reply-To"] = "newsletter@acmecorp.example"
    msg["Authentication-Results"] = "mx.example.com; spf=pass smtp.mailfrom=acmecorp.example; dkim=pass; dmarc=pass"

    text_body = (
        "Hi there,\n\n"
        "Here's what's new at Acme Corp this month: a product update, a blog post, "
        "and our upcoming webinar schedule.\n\n"
        "Read more: https://acmecorp.example/newsletter/november\n\n"
        "Thanks for being a subscriber!\n"
        "The Acme Corp Team\n"
    )
    html_body = (
        "<html><body>"
        "<p>Hi there,</p>"
        "<p>Here's what's new at Acme Corp this month: a product update, a blog "
        "post, and our upcoming webinar schedule.</p>"
        '<p><a href="https://acmecorp.example/newsletter/november">Read more</a></p>'
        "<p>Thanks for being a subscriber!<br>The Acme Corp Team</p>"
        "</body></html>"
    )
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")
    msg.add_attachment(
        b"%PDF-1.4 fake pdf content for testing",
        maintype="application",
        subtype="pdf",
        filename="november-report.pdf",
    )
    return msg


def main() -> None:
    SAMPLES.mkdir(parents=True, exist_ok=True)
    phishing_path = SAMPLES / "phishing_example.eml"
    benign_path = SAMPLES / "benign_example.eml"
    phishing_path.write_bytes(bytes(_build_phishing_email()))
    benign_path.write_bytes(bytes(_build_benign_email()))
    print(f"wrote {phishing_path}")
    print(f"wrote {benign_path}")


if __name__ == "__main__":
    main()
