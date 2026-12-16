"""Loads a .eml file with Python's standard library `email` module and pulls out the
handful of things the rest of this package's checks need: key headers, the plain-text
and HTML bodies, and a list of attachments. No third-party dependency, no network
access - this only ever reads a file already on disk.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr


@dataclass(frozen=True)
class Attachment:
    filename: str
    content_type: str
    size: int


@dataclass(frozen=True)
class Email:
    subject: str
    from_header: str
    from_name: str
    from_address: str
    reply_to_header: str | None
    reply_to_address: str | None
    return_path_header: str | None
    return_path_address: str | None
    authentication_results: str | None
    text_body: str
    html_body: str
    attachments: list[Attachment] = field(default_factory=list)


def _addr_of(header_value: str | None) -> tuple[str, str]:
    """Returns (display_name, address) for a header value, tolerating missing/odd
    input the same way a mail client would (empty strings, never an exception)."""
    if not header_value:
        return "", ""
    name, addr = parseaddr(header_value)
    return name, addr.lower()


def load_eml(path: str) -> Email:
    with open(path, "rb") as fh:
        msg = BytesParser(policy=policy.default).parse(fh)

    from_header = msg.get("From", "") or ""
    from_name, from_address = _addr_of(from_header)

    reply_to_header = msg.get("Reply-To")
    _, reply_to_address = _addr_of(reply_to_header) if reply_to_header else ("", None)

    return_path_header = msg.get("Return-Path")
    _, return_path_address = _addr_of(return_path_header) if return_path_header else ("", None)

    text_body = ""
    html_body = ""
    attachments: list[Attachment] = []

    if msg.is_multipart():
        parts = msg.walk()
    else:
        parts = [msg]

    for part in parts:
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        content_type = part.get_content_type()
        filename = part.get_filename()

        if filename and (disposition == "attachment" or (disposition != "inline" and filename)):
            try:
                payload = part.get_payload(decode=True) or b""
            except Exception:
                payload = b""
            attachments.append(Attachment(filename=filename, content_type=content_type, size=len(payload)))
            continue

        if content_type == "text/plain" and not text_body:
            try:
                text_body = part.get_content()
            except Exception:
                text_body = ""
        elif content_type == "text/html" and not html_body:
            try:
                html_body = part.get_content()
            except Exception:
                html_body = ""

    return Email(
        subject=msg.get("Subject", "") or "",
        from_header=from_header,
        from_name=from_name,
        from_address=from_address,
        reply_to_header=reply_to_header,
        reply_to_address=reply_to_address if reply_to_address else None,
        return_path_header=return_path_header,
        return_path_address=return_path_address if return_path_address else None,
        authentication_results=msg.get("Authentication-Results"),
        text_body=text_body,
        html_body=html_body,
        attachments=attachments,
    )
