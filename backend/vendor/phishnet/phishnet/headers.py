"""Header-based phishing indicators: a spoofed display name, a Reply-To/Return-Path
that quietly redirects replies elsewhere, failed SPF/DKIM/DMARC, and a From address
on a domain that looks like it's impersonating a known brand.
"""
from __future__ import annotations

import re

from .brands import find_lookalike, is_subdomain_of
from .eml import Email
from .findings import Indicator

_AUTH_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", re.IGNORECASE)


def _domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def check_display_name_lookalike(email: Email) -> list[Indicator]:
    """A classic trick: the display name says "PayPal" (or similar), but the actual
    address is on an unrelated or lookalike domain."""
    indicators = []
    name_lower = email.from_name.lower()
    from_domain = _domain_of(email.from_address)
    if not name_lower or not from_domain:
        return indicators

    from .brands import KNOWN_BRANDS
    for brand, official in KNOWN_BRANDS.items():
        if brand in name_lower and not is_subdomain_of(from_domain, official):
            indicators.append(Indicator(
                check="header.display_name_brand_mismatch",
                severity="high",
                summary=f"From display name mentions '{brand}' but the actual "
                        f"address is on '{from_domain}', not '{official}' or a "
                        f"subdomain of it",
                evidence=[email.from_header],
            ))
            break  # one match is enough signal; don't pile on for every brand name
    return indicators


def check_from_domain_lookalike(email: Email) -> list[Indicator]:
    from_domain = _domain_of(email.from_address)
    hit = find_lookalike(from_domain)
    if not hit:
        return []
    brand, official = hit
    return [Indicator(
        check="header.from_domain_lookalike",
        severity="high",
        summary=f"From address domain '{from_domain}' closely resembles "
                f"'{official}' ({brand}) without actually being it",
        evidence=[email.from_address],
    )]


def check_reply_to_mismatch(email: Email) -> list[Indicator]:
    if not email.reply_to_address:
        return []
    from_domain = _domain_of(email.from_address)
    reply_domain = _domain_of(email.reply_to_address)
    if not from_domain or not reply_domain:
        return []
    if reply_domain == from_domain or is_subdomain_of(reply_domain, from_domain) or is_subdomain_of(from_domain, reply_domain):
        return []
    return [Indicator(
        check="header.reply_to_mismatch",
        severity="medium",
        summary=f"Reply-To domain ('{reply_domain}') differs from the From domain "
                f"('{from_domain}') - replies would go somewhere other than where "
                f"the message claims to be from",
        evidence=[f"From: {email.from_address}", f"Reply-To: {email.reply_to_address}"],
    )]


def check_return_path_mismatch(email: Email) -> list[Indicator]:
    if not email.return_path_address:
        return []
    from_domain = _domain_of(email.from_address)
    rp_domain = _domain_of(email.return_path_address)
    if not from_domain or not rp_domain:
        return []
    if rp_domain == from_domain or is_subdomain_of(rp_domain, from_domain) or is_subdomain_of(from_domain, rp_domain):
        return []
    return [Indicator(
        check="header.return_path_mismatch",
        severity="low",
        summary=f"Return-Path domain ('{rp_domain}') differs from the From domain "
                f"('{from_domain}') - this alone is common with legitimate bulk-mail "
                f"infrastructure, but is worth noting alongside other signals",
        evidence=[f"From: {email.from_address}", f"Return-Path: {email.return_path_address}"],
    )]


def check_authentication_results(email: Email) -> list[Indicator]:
    if not email.authentication_results:
        return []
    indicators = []
    for mechanism, result in _AUTH_RESULT_RE.findall(email.authentication_results):
        result_lower = result.lower()
        if result_lower in ("fail", "softfail"):
            indicators.append(Indicator(
                check="header.authentication_failure",
                severity="high" if result_lower == "fail" else "medium",
                summary=f"{mechanism.upper()} check {result_lower}ed according to "
                        f"this message's Authentication-Results header",
                evidence=[email.authentication_results],
            ))
    return indicators


def run_header_checks(email: Email) -> list[Indicator]:
    indicators = []
    indicators += check_display_name_lookalike(email)
    indicators += check_from_domain_lookalike(email)
    indicators += check_reply_to_mismatch(email)
    indicators += check_return_path_mismatch(email)
    indicators += check_authentication_results(email)
    return indicators
