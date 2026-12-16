"""phishnet - a small local phishing-email analyzer.

Parses .eml files with Python's standard library `email` module, applies a handful
of well-known phishing indicators (header spoofing/mismatches, failed SPF/DKIM/DMARC,
lookalike domains, masked links, urgency language, dangerous attachments), and
produces a weighted risk score and verdict. Everything operates on a file you
already have - there is no network code anywhere in this package (no DNS lookups,
no fetching linked pages, no live reputation lookups).
"""

__version__ = "1.0.0"
