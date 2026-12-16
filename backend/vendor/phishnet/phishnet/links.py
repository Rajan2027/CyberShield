"""Link-based phishing indicators: anchor text that names one destination while the
actual href goes somewhere else (the classic "masked link"), raw IP-address URLs,
known link-shortener domains, and lookalike brand domains in any link.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlparse

from .brands import find_lookalike
from .eml import Email
from .findings import Indicator

_URL_RE = re.compile(r"https?://[^\s<>\"']+")
_IP_HOST_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_BARE_DOMAIN_IN_TEXT_RE = re.compile(
    r"\b(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:/\S*)?\b", re.IGNORECASE
)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly",
}


@dataclass(frozen=True)
class Link:
    href: str
    anchor_text: str


class _AnchorExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[Link] = []
        self._current_href: str | None = None
        self._current_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            self._current_href = href
            self._current_text = []

    def handle_data(self, data):
        if self._current_href is not None:
            self._current_text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._current_href is not None:
            self.links.append(Link(href=self._current_href, anchor_text="".join(self._current_text).strip()))
            self._current_href = None
            self._current_text = []


def extract_html_links(html_body: str) -> list[Link]:
    parser = _AnchorExtractor()
    parser.feed(html_body or "")
    return parser.links


def extract_plain_urls(text_body: str) -> list[str]:
    return _URL_RE.findall(text_body or "")


def _domain_of_url(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def check_masked_links(email: Email) -> list[Indicator]:
    indicators = []
    for link in extract_html_links(email.html_body):
        m = _BARE_DOMAIN_IN_TEXT_RE.search(link.anchor_text)
        if not m:
            continue  # anchor text doesn't look like it's claiming a destination
        claimed_domain = m.group(1).lower()
        actual_domain = _domain_of_url(link.href)
        if not actual_domain:
            continue
        if claimed_domain == actual_domain or actual_domain.endswith("." + claimed_domain):
            continue
        indicators.append(Indicator(
            check="link.masked_link",
            severity="high",
            summary=f"link text says '{claimed_domain}' but actually points to "
                    f"'{actual_domain}' - a classic way to disguise a malicious link",
            evidence=[f"text: {link.anchor_text!r}", f"href: {link.href}"],
        ))
    return indicators


def _all_link_destinations(email: Email) -> list[str]:
    urls = [link.href for link in extract_html_links(email.html_body)]
    urls += extract_plain_urls(email.text_body)
    return urls


def check_ip_literal_links(email: Email) -> list[Indicator]:
    indicators = []
    seen = set()
    for url in _all_link_destinations(email):
        domain = _domain_of_url(url)
        if domain and _IP_HOST_RE.match(domain) and domain not in seen:
            seen.add(domain)
            indicators.append(Indicator(
                check="link.ip_literal_url",
                severity="medium",
                summary=f"link points directly to a raw IP address ({domain}) "
                        f"instead of a domain name - legitimate organizations "
                        f"essentially never do this",
                evidence=[url],
            ))
    return indicators


def check_shortened_links(email: Email) -> list[Indicator]:
    indicators = []
    seen = set()
    for url in _all_link_destinations(email):
        domain = _domain_of_url(url)
        if domain in SHORTENER_DOMAINS and domain not in seen:
            seen.add(domain)
            indicators.append(Indicator(
                check="link.shortened_url",
                severity="low",
                summary=f"link uses a URL shortener ('{domain}') that hides its "
                        f"real destination until clicked",
                evidence=[url],
            ))
    return indicators


def check_lookalike_links(email: Email) -> list[Indicator]:
    indicators = []
    seen = set()
    for url in _all_link_destinations(email):
        domain = _domain_of_url(url)
        hit = find_lookalike(domain)
        if hit and domain not in seen:
            seen.add(domain)
            brand, official = hit
            indicators.append(Indicator(
                check="link.lookalike_domain",
                severity="high",
                summary=f"link domain '{domain}' closely resembles '{official}' "
                        f"({brand}) without actually being it",
                evidence=[url],
            ))
    return indicators


def run_link_checks(email: Email) -> list[Indicator]:
    indicators = []
    indicators += check_masked_links(email)
    indicators += check_ip_literal_links(email)
    indicators += check_shortened_links(email)
    indicators += check_lookalike_links(email)
    return indicators
