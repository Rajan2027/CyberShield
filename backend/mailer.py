"""Optional outgoing email over SMTP. Nothing is sent unless CYBERSHIELD_SMTP_HOST and CYBERSHIELD_PUBLIC_URL are set.

CYBERSHIELD_SMTP_HOST, _PORT (default 587), _USER, _PASSWORD, _FROM, and _TLS (starttls|ssl|none, default starttls).
CYBERSHIELD_PUBLIC_URL is the address people use to reach this server (for example https://shield.example.com).
It is configured, never taken from the request, so a forged Host header cannot point a link at another site.
"""
from __future__ import annotations

import logging
import os
import smtplib
import ssl
from email.message import EmailMessage

log = logging.getLogger("cybershield.mail")


def public_url() -> str:
    return os.getenv("CYBERSHIELD_PUBLIC_URL", "").strip().rstrip("/")


def configured() -> bool:
    return bool(os.getenv("CYBERSHIELD_SMTP_HOST", "").strip() and public_url().startswith(("http://", "https://")))


def link(fragment: str) -> str:
    """A link into the single-page app. The token sits after '#', which browsers never send to the server."""
    return f"{public_url()}/#{fragment}"


def send(to: str, subject: str, body: str) -> bool:
    """Send one plain-text email. Returns False (and logs the reason, never the body) when it cannot."""
    if not configured():
        return False
    host = os.environ["CYBERSHIELD_SMTP_HOST"].strip()
    port = int(os.getenv("CYBERSHIELD_SMTP_PORT", "587"))
    mode = os.getenv("CYBERSHIELD_SMTP_TLS", "starttls").lower()
    sender = os.getenv("CYBERSHIELD_SMTP_FROM") or os.getenv("CYBERSHIELD_SMTP_USER") or "cybershield@localhost"
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, to, subject
    msg.set_content(body)
    try:
        context = ssl.create_default_context()
        client = smtplib.SMTP_SSL(host, port, timeout=15, context=context) if mode == "ssl" else smtplib.SMTP(host, port, timeout=15)
        with client:
            if mode == "starttls":
                client.starttls(context=context)
            user = os.getenv("CYBERSHIELD_SMTP_USER")
            if user:
                client.login(user, os.getenv("CYBERSHIELD_SMTP_PASSWORD", ""))
            client.send_message(msg)
        return True
    except (OSError, smtplib.SMTPException) as exc:
        log.warning("email to a recipient failed: %s", type(exc).__name__)
        return False
