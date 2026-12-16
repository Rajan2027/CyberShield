"""Attachment-based phishing indicators: directly dangerous executable extensions,
the double-extension trick (e.g. "invoice.pdf.exe" - looks like a PDF at a glance),
and macro-enabled Office formats.
"""
from __future__ import annotations

from .eml import Email
from .findings import Indicator

_DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".jse", ".vbs", ".vbe",
    ".wsf", ".jar", ".msi", ".ps1", ".hta",
}
_MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm"}
_BENIGN_LOOKING_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}


def _extensions_of(filename: str) -> list[str]:
    name = filename.lower()
    return ["." + part for part in name.split(".")[1:]] if "." in name else []


def check_attachments(email: Email) -> list[Indicator]:
    indicators = []
    for att in email.attachments:
        exts = _extensions_of(att.filename)
        if not exts:
            continue
        last_ext = exts[-1]

        if len(exts) >= 2 and exts[-2] in _BENIGN_LOOKING_EXTENSIONS and last_ext in _DANGEROUS_EXTENSIONS:
            indicators.append(Indicator(
                check="attachment.double_extension",
                severity="high",
                summary=f"attachment '{att.filename}' uses a double extension "
                        f"({exts[-2]}{last_ext}) - likely disguising an executable "
                        f"as a harmless document/image",
                evidence=[att.filename],
            ))
            continue

        if last_ext in _DANGEROUS_EXTENSIONS:
            indicators.append(Indicator(
                check="attachment.dangerous_extension",
                severity="high",
                summary=f"attachment '{att.filename}' has an executable/script "
                        f"extension ({last_ext}) - these can run code the moment "
                        f"they're opened",
                evidence=[att.filename],
            ))
        elif last_ext in _MACRO_EXTENSIONS:
            indicators.append(Indicator(
                check="attachment.macro_enabled_document",
                severity="medium",
                summary=f"attachment '{att.filename}' is a macro-enabled Office "
                        f"document ({last_ext}) - a common way to run malicious "
                        f"code via 'Enable Content'",
                evidence=[att.filename],
            ))

    return indicators
