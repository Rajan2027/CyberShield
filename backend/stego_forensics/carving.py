"""Find other files inside a file by their signatures, then validate each hit.

A signature match alone is never reported. Every hit must pass a format-specific check, and hits inside
compressed image data are down-weighted because random bytes match short signatures by chance.
"""
from __future__ import annotations

import zlib

from backend.stego_forensics.common import Analysis, overlapping, sha256, u16, u32

MAX_HITS_PER_KIND = 25
MAX_HITS = 120
ZIP_METHODS = {0, 8, 9, 12, 14, 93, 95, 98}


def _png(data: bytes, p: int):
    if data[p + 12:p + 16] != b"IHDR" or u32(data, p + 8) != 13 or p + 33 > len(data):
        return None
    if zlib.crc32(data[p + 12:p + 29]) & 0xFFFFFFFF != u32(data, p + 29):
        return None
    pos, steps = p + 8, 0
    while pos + 12 <= len(data) and steps < 5000:
        length, ctype = u32(data, pos), data[pos + 4:pos + 8]
        if length > len(data) or pos + 12 + length > len(data):
            return ("png", None, "high", "valid IHDR checksum, no end chunk")
        pos += 12 + length
        steps += 1
        if ctype == b"IEND":
            return ("png", pos, "high", "valid IHDR checksum and an IEND chunk")
    return ("png", None, "high", "valid IHDR checksum")


def _jpeg(data: bytes, p: int):
    if p + 6 > len(data) or data[p + 3] not in (*range(0xE0, 0xF0), 0xDB, 0xC0, 0xC2, 0xFE, 0xC4):
        return None
    seglen = u16(data, p + 4)
    if seglen < 2 or p + 4 + seglen + 2 > len(data) or data[p + 4 + seglen] != 0xFF:
        return None
    end = data.find(b"\xff\xd9", p + 4 + seglen)
    return ("jpeg", end + 2 if end > 0 else None, "medium", "valid first segment" + (" and an end marker" if end > 0 else ""))


def _zip(data: bytes, p: int):
    if p + 30 > len(data) or u16(data, p + 4, "little") > 63 or u16(data, p + 8, "little") not in ZIP_METHODS:
        return None
    nlen = u16(data, p + 26, "little")
    if nlen == 0 or nlen > 1024 or p + 30 + nlen > len(data):
        return None
    name = data[p + 30:p + 30 + nlen]
    if not all(32 <= b < 127 or b >= 128 for b in name):
        return None
    eocd = data.rfind(b"PK\x05\x06")
    if eocd > p and eocd + 22 <= len(data):
        return ("zip", eocd + 22 + u16(data, eocd + 20, "little"), "high",
                f"valid entry header ('{name[:40].decode('utf-8', 'replace')}') and an end-of-archive record")
    return ("zip", None, "medium", f"valid entry header ('{name[:40].decode('utf-8', 'replace')}') but no end record")


def _gif(data: bytes, p: int):
    if p + 10 > len(data) or u16(data, p + 6, "little") == 0 or u16(data, p + 8, "little") == 0:
        return None
    return ("gif", None, "medium", "valid header with non-zero size")


def _pdf(data: bytes, p: int):
    if not (data[p + 5:p + 6].isdigit() and data[p + 6:p + 7] == b"." and data[p + 7:p + 8].isdigit()):
        return None
    end = data.rfind(b"%%EOF", p)
    return ("pdf", end + 5 if end > p else None, "medium", "valid version string" + (" and an end marker" if end > p else ""))


def _pe(data: bytes, p: int):
    if p + 64 > len(data):
        return None
    lfanew = u32(data, p + 0x3C, "little")
    if 64 <= lfanew <= 1024 and data[p + lfanew:p + lfanew + 4] == b"PE\x00\x00":
        return ("exe", None, "high", "valid DOS header that points to a PE header")
    return None


def _elf(data: bytes, p: int):
    if p + 20 > len(data) or data[p + 4] not in (1, 2) or data[p + 5] not in (1, 2) or data[p + 6] != 1:
        return None
    return ("elf", None, "medium", "valid class, byte order and version fields")


def _rar(data: bytes, p: int):
    return ("rar", None, "medium", "valid RAR signature with version byte")


def _7z(data: bytes, p: int):
    if p + 32 > len(data) or data[p + 6] != 0:
        return None
    if zlib.crc32(data[p + 12:p + 32]) & 0xFFFFFFFF != u32(data, p + 8, "little"):
        return None
    return ("7z", None, "high", "valid start-header checksum")


def _gzip(data: bytes, p: int):
    if p + 10 > len(data) or data[p + 3] & 0xE0 or (data[p + 9] > 13 and data[p + 9] != 255):
        return None
    return ("gzip", None, "low", "valid flag and system bytes")


def _bzip2(data: bytes, p: int):
    if p + 10 > len(data) or not (0x31 <= data[p + 3] <= 0x39) or data[p + 4:p + 10] != b"\x31\x41\x59\x26\x53\x59":
        return None
    return ("bzip2", None, "medium", "valid block magic")


def _sqlite(data: bytes, p: int):
    page = u16(data, p + 16)
    if p + 100 > len(data) or not (page == 1 or (512 <= page <= 32768 and page & (page - 1) == 0)):
        return None
    return ("sqlite", None, "medium", "valid page size")


SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", _png), (b"\xff\xd8\xff", _jpeg), (b"PK\x03\x04", _zip), (b"GIF89a", _gif), (b"GIF87a", _gif),
    (b"%PDF-", _pdf), (b"MZ", _pe), (b"\x7fELF", _elf), (b"Rar!\x1a\x07", _rar), (b"7z\xbc\xaf\x27\x1c", _7z),
    (b"\x1f\x8b\x08", _gzip), (b"BZh", _bzip2), (b"SQLite format 3\x00", _sqlite),
]

SEVERITY = {"exe": "high", "elf": "high", "zip": "medium", "rar": "medium", "7z": "medium", "gzip": "medium", "bzip2": "medium",
            "sqlite": "medium", "pdf": "medium", "png": "medium", "jpeg": "medium", "gif": "medium"}
LABEL = {"exe": "Windows program (PE)", "elf": "Linux program (ELF)", "zip": "ZIP archive", "rar": "RAR archive",
         "7z": "7-Zip archive", "gzip": "gzip data", "bzip2": "bzip2 data", "sqlite": "SQLite database", "pdf": "PDF document",
         "png": "PNG image", "jpeg": "JPEG image", "gif": "GIF image"}


def _location(a: Analysis, offset: int) -> tuple[str, str]:
    hits = overlapping(a.regions, offset, offset + 1)
    for kind in ("trailing", "gap", "padding", "unparsed"):
        if any(r["kind"] == kind for r in hits):
            return kind, next(r["label"] for r in hits if r["kind"] == kind)
    for r in hits:
        if r["kind"] in ("image_data", "media_data"):
            return "compressed_data", r["label"]
    for r in hits:
        if r["kind"] in ("segment", "chunk", "frame", "block", "box", "tag", "list", "ifd"):
            return "metadata", r["label"]
    return "unknown", "outside any known region"


def carve(data: bytes, a: Analysis, host: str) -> None:
    total = 0
    for sig, validator in SIGNATURES:
        found = 0
        pos = data.find(sig, 1)
        while pos != -1 and found < MAX_HITS_PER_KIND and total < MAX_HITS:
            a.deadline.check()
            result = validator(data, pos)
            if result:
                kind, end, confidence, why = result
                if kind == host and pos < 4:
                    pos = data.find(sig, pos + 1)
                    continue
                found += 1
                total += 1
                location_kind, location = _location(a, pos)
                notes = [why]
                if location_kind == "compressed_data":
                    notes.append("the position is inside compressed data, where short signatures match by chance")
                    confidence = {"high": "medium", "medium": "low", "low": "low"}[confidence]
                if location_kind == "metadata" and kind in ("jpeg", "png") and ("exif" in location.lower() or "APP1" in location
                                                                                    or "APIC" in location or "PICTURE" in location):
                    notes.append("a preview or cover image in metadata is normal")
                    confidence = "low"
                length = (end - pos) if end else (len(data) - pos)
                span = data[pos:pos + length]
                item = {"kind": kind, "label": LABEL[kind], "offset": pos, "size": length, "size_known": bool(end),
                        "sha256": sha256(span), "confidence": confidence, "location": location, "location_kind": location_kind,
                        "validation": "; ".join(notes), "extraction_status": "not_extracted"}
                a.embedded.append(item)
                benign = confidence == "low" and location_kind in ("compressed_data", "metadata")
                if not benign:
                    severity = "low" if location_kind == "compressed_data" else SEVERITY[kind]
                    a.add(f"embedded.{kind}", f"{LABEL[kind]} structure found inside the file", "confirmed_embedded", severity,
                          confidence, "signature carving with format validation",
                          f"Bytes at offset {pos} form a valid {LABEL[kind]} header ({why}). The position is: {location}.",
                          "This shows that a structurally valid object sits at that offset. It does not show how it got there "
                          "or why. Files that are valid in two formats at once, and formats that attach other files, look the same. "
                          "Nothing was extracted or opened.",
                          "Open the Embedded content tab. Do not open the object until you know what it is.",
                          offset=pos, length=length, kind=kind, size_known=bool(end), sha256=item["sha256"], location=location)
            pos = data.find(sig, pos + 1)
    if total >= MAX_HITS:
        a.warn("The embedded-content hit limit was reached, so some hits were not listed.")
