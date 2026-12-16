"""A small, bundled list of commonly-impersonated brands and simple lookalike-domain
detection against it. This is deliberately a short, illustrative list for teaching -
not a live brand-protection feed - and the similarity check is a plain string-distance
heuristic, not a trained model.
"""
from __future__ import annotations

import difflib

# brand name -> its one official domain, for this tool's purposes. Real companies
# often own several legitimate domains; this list intentionally keeps one each to
# keep the heuristic simple and explainable.
KNOWN_BRANDS = {
    "paypal": "paypal.com",
    "apple": "apple.com",
    "microsoft": "microsoft.com",
    "amazon": "amazon.com",
    "google": "google.com",
    "netflix": "netflix.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "ups": "ups.com",
    "linkedin": "linkedin.com",
    "dropbox": "dropbox.com",
    "docusign": "docusign.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
}

_SIMILARITY_THRESHOLD = 0.75


def registrable_label(domain: str) -> str:
    """A rough stand-in for "the registrable part of the domain, without the TLD" -
    good enough for the simple two/three-label domains this tool is built to look
    at, without pulling in a full public-suffix list."""
    domain = domain.lower().removeprefix("www.")
    parts = domain.split(".")
    if len(parts) < 2:
        return domain
    return parts[-2]


def is_subdomain_of(domain: str, official_domain: str) -> bool:
    domain = domain.lower().removeprefix("www.")
    return domain == official_domain or domain.endswith("." + official_domain)


def find_lookalike(domain: str) -> tuple[str, str] | None:
    """If `domain` looks like an attempt to impersonate one of KNOWN_BRANDS (but
    isn't that brand's real domain or a real subdomain of it), returns
    (brand_name, official_domain). Otherwise returns None."""
    if not domain:
        return None
    domain = domain.lower()
    label = registrable_label(domain)

    for brand, official in KNOWN_BRANDS.items():
        if is_subdomain_of(domain, official):
            continue  # the real thing (or a real subdomain of it) - not a lookalike
        if label == brand:
            continue  # same label, different TLD entirely isn't this check's job
        if brand in label:
            return brand, official  # e.g. "paypal-secure-login" contains "paypal"
        ratio = difflib.SequenceMatcher(None, label, brand).ratio()
        if ratio >= _SIMILARITY_THRESHOLD:
            return brand, official  # e.g. "paypa1" is a close character-level match
    return None
