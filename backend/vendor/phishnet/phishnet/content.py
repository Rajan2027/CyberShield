"""Plain keyword-based scoring for the pressure/urgency language phishing emails
commonly use to short-circuit careful reading. Deliberately simple - a small,
hand-picked phrase list per category, not a trained classifier - and documented as
such; it's meant to catch the obvious cases, not every rewording of them.
"""
from __future__ import annotations


from .eml import Email
from .findings import Indicator

_CATEGORY_PHRASES = {
    "urgency": [
        "act now", "immediate action required", "within 24 hours", "act immediately",
        "urgent action required", "respond immediately", "time-sensitive",
        "expires today", "final notice",
    ],
    "threat": [
        "account will be suspended", "account has been locked", "account will be closed",
        "unusual activity", "legal action will be taken", "your account will be terminated",
        "suspended due to",
    ],
    "credential_request": [
        "verify your account", "confirm your identity", "verify your password",
        "update your payment information", "confirm your password", "re-enter your password",
        "click here to verify", "validate your account",
    ],
    "too_good_to_be_true": [
        "you have won", "claim your prize", "you've been selected", "free gift",
        "congratulations you have been chosen",
    ],
}


def score_content(email: Email) -> list[Indicator]:
    body = f"{email.subject}\n{email.text_body}\n{email.html_body}".lower()
    indicators = []
    matched_categories = {}

    for category, phrases in _CATEGORY_PHRASES.items():
        hits = [p for p in phrases if p in body]
        if hits:
            matched_categories[category] = hits

    if not matched_categories:
        return indicators

    total_categories = len(matched_categories)
    # One category alone (e.g. just "urgent action required") is mild; stacking
    # multiple pressure tactics together (urgency + threat + a credential ask, say)
    # is a much stronger phishing signal than any one of them alone.
    if total_categories >= 2:
        severity = "high"
    else:
        severity = "medium" if len(next(iter(matched_categories.values()))) >= 2 else "low"

    evidence = [f"{cat}: {', '.join(hits)}" for cat, hits in matched_categories.items()]
    indicators.append(Indicator(
        check="content.pressure_language",
        severity=severity,
        summary=f"message uses {total_categories} categor{'y' if total_categories == 1 else 'ies'} "
                f"of classic phishing pressure language "
                f"({', '.join(matched_categories)})",
        evidence=evidence,
    ))
    return indicators
