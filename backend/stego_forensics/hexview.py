"""Read-only views of stored bytes: a hex dump of at most 4 KiB and a bounded search."""
from __future__ import annotations

import re

MAX_READ = 4096
MAX_HITS = 50
MAX_QUERY = 64


def _ascii(chunk: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)


def dump(data: bytes, offset: int, length: int, regions: list[dict]) -> dict:
    offset = max(0, min(offset, len(data)))
    length = max(1, min(length, MAX_READ, len(data) - offset)) if len(data) > offset else 0
    rows = []
    for start in range(offset, offset + length, 16):
        chunk = data[start:min(start + 16, offset + length)]
        label = next((r["label"] for r in regions if r["start"] <= start < r["end"] and r["kind"] not in ("header",)),
                     next((r["label"] for r in regions if r["start"] <= start < r["end"]), ""))
        rows.append({"offset": start, "hex": chunk.hex(" "), "ascii": _ascii(chunk), "region": label})
    return {"offset": offset, "length": length, "total_size": len(data), "rows": rows}


def search(data: bytes, query: str, mode: str) -> dict:
    query = query.strip()
    if not query or len(query) > MAX_QUERY * 2:
        raise ValueError("Enter something to search for.")
    if mode == "hex":
        cleaned = re.sub(r"[\s:,-]|0x", "", query)
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", cleaned) or len(cleaned) // 2 > MAX_QUERY:
            raise ValueError("Hex searches need pairs of hex digits, for example 50 4b 03 04.")
        needle = bytes.fromhex(cleaned)
    else:
        needle = query.encode("utf-8")
        if len(needle) > MAX_QUERY:
            raise ValueError("The text is too long.")
    hits: list[int] = []
    pos = data.find(needle)
    while pos != -1 and len(hits) < MAX_HITS:
        hits.append(pos)
        pos = data.find(needle, pos + 1)
    return {"query_bytes": len(needle), "hits": hits, "more": pos != -1}
