"""logsift - a small local log analyzer / mini-SIEM.

Parses auth-log-style SSH logs and web server access logs, applies a handful of
well-known detection rules (brute force, user enumeration, scanner behavior,
injection attempts in requests, suspicious user agents), and produces alerts plus a
summary report. Everything operates on log *files* you already have - there is no
network code anywhere in this package.
"""

__version__ = "1.0.0"
