"""Just enough DNS parsing to pull the queried name out of a UDP/53 packet's payload -
the DNS header plus the first question's QNAME. No answers, no compression-pointer
resolution beyond what a query section needs (queries don't use pointers), no
TCP-based DNS.
"""
from __future__ import annotations

import struct


def parse_dns_query_name(payload: bytes) -> str | None:
    if len(payload) < 12:
        return None
    qdcount = struct.unpack_from(">H", payload, 4)[0]
    if qdcount < 1:
        return None

    offset = 12
    labels = []
    while offset < len(payload):
        length = payload[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:  # a compression pointer - not valid in a query's QNAME
            return None
        offset += 1
        if offset + length > len(payload):
            return None
        labels.append(payload[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    else:
        return None

    if not labels:
        return None
    return ".".join(labels)
