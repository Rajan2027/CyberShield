"""Structure readers for PNG, JPEG, BMP and TIFF. They measure and describe; they never decode pixels."""
from __future__ import annotations

import re
import zlib

from typing import Literal

from backend.stego_forensics.common import MAX_CHUNKS, Analysis, clean, u16, u32

PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_KNOWN = {
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB", b"cICP", b"mDCV",
    b"cLLI", b"tEXt", b"zTXt", b"iTXt", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"eXIf", b"tIME", b"acTL", b"fcTL",
    b"fdAT", b"oFFs", b"pCAL", b"sCAL", b"sTER",
}
LARGE_TEXT = 2048
LARGE_PRIVATE = 256


def _png_text(a: Analysis, ctype: bytes, body: bytes, offset: int) -> None:
    try:
        if ctype == b"tEXt":
            key, _, value = body.partition(b"\x00")
        elif ctype == b"zTXt":
            key, _, rest = body.partition(b"\x00")
            value = zlib.decompressobj().decompress(rest[1:], 65536)
        else:  # iTXt
            key, _, rest = body.partition(b"\x00")
            compressed, method = rest[0:1], rest[1:2]
            rest = rest[2:]
            _lang, _, rest = rest.partition(b"\x00")
            _trans, _, text = rest.partition(b"\x00")
            value = zlib.decompressobj().decompress(text, 65536) if compressed == b"\x01" and method == b"\x00" else text
    except (zlib.error, ValueError, IndexError):
        a.warn(f"A {ctype.decode('latin-1')} chunk at offset {offset} could not be read.")
        return
    name = clean(key, 60)
    a.meta(f"text:{name}", clean(value, 200))
    if len(body) > LARGE_TEXT:
        compact = re.sub(rb"\s", b"", value[:4096])
        looks_encoded = len(compact) > 200 and re.fullmatch(rb"[A-Za-z0-9+/=_-]+", compact) is not None
        a.add("png.large_text", "Unusually large text chunk", "structural_anomaly", "low", "medium", "png chunk walk",
              f"The {ctype.decode('latin-1')} chunk '{name}' holds {len(body)} bytes of text"
              + (", and the text looks like Base64 or similar encoded data." if looks_encoded else "."),
              "Large text chunks are normal for some programs, such as image generators that store prompts or settings.",
              "Read the text in the Metadata tab.", offset=offset, length=len(body), keyword=name, looks_encoded=looks_encoded)


def analyze_png(data: bytes, a: Analysis) -> None:
    pos, size = 8, len(data)
    a.region(0, 8, "header", "PNG signature")
    seen_iend = False
    count = 0
    idat_total = 0
    while pos + 12 <= size and count < MAX_CHUNKS:
        a.deadline.check()
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8]
        if length > 0x7FFFFFFF or pos + 12 + length > size:
            a.add("png.truncated_chunk", "A chunk runs past the end of the file", "structural_anomaly", "medium", "high",
                  "png chunk walk", f"The {clean(ctype, 8)} chunk at offset {pos} claims {length} bytes but only "
                  f"{max(size - pos - 8, 0)} remain.", "A truncated download or a damaged file looks the same.",
                  "Compare with the original copy if one exists.", offset=pos, length=size - pos)
            a.region(pos, size - pos, "unparsed", "Unreadable after a bad chunk length")
            a.parse_failed = True
            return
        body = data[pos + 8:pos + 8 + length]
        crc = u32(data, pos + 8 + length)
        crc_ok = (zlib.crc32(ctype + body) & 0xFFFFFFFF) == crc
        name = ctype.decode("latin-1", "replace")
        a.region(pos, length + 12, "chunk", name, crc_ok=crc_ok)
        count += 1
        if not crc_ok:
            a.add("png.bad_crc", f"{clean(name, 8)} chunk checksum does not match", "structural_anomaly", "medium", "high",
                  "png crc check", f"The stored checksum of the {clean(name, 8)} chunk at offset {pos} does not match its bytes.",
                  "Damage in transit has the same effect. Some tools edit chunk bytes without fixing the checksum.",
                  "Compare with the original copy if one exists.", offset=pos, length=length + 12)
        if ctype == b"IHDR" and length == 13:
            w, h = u32(body, 0), u32(body, 4)
            a.meta("width", w)
            a.meta("height", h)
            a.meta("bit_depth", body[8])
            a.meta("color_type", body[9])
            a.meta("interlace", body[12])
            if w * h > 100_000_000 or w == 0 or h == 0:
                a.add("png.extreme_dimensions", "Unusual image dimensions", "structural_anomaly", "medium", "high",
                      "png header check", f"The header declares {w} by {h} pixels.",
                      "A few legitimate images are huge, but a very large size with a small file is how decompression "
                      "bombs are built. This engine never decodes pixels.", "Do not open the file in an image viewer.",
                      offset=pos, length=25)
        elif ctype in (b"tEXt", b"zTXt", b"iTXt"):
            _png_text(a, ctype, body, pos)
        elif ctype == b"eXIf":
            parse_tiff(body, a, base=pos + 8, source="PNG eXIf")
        elif ctype == b"tIME" and length == 7:
            a.meta("modified", f"{u16(body, 0)}-{body[2]:02d}-{body[3]:02d} {body[4]:02d}:{body[5]:02d}:{body[6]:02d}")
        elif ctype == b"IDAT":
            idat_total += length
        elif ctype not in PNG_KNOWN:
            ancillary = bool(ctype[0] & 0x20) if ctype else True
            private = bool(ctype[1] & 0x20) if len(ctype) > 1 else True
            if length >= LARGE_PRIVATE or not ancillary:
                a.add("png.unknown_chunk", f"Unknown chunk {clean(name, 8)}", "structural_anomaly",
                      "medium" if length >= 1024 else "low", "medium", "png chunk walk",
                      f"The file has a '{clean(name, 8)}' chunk of {length} bytes that is not part of the PNG standard"
                      f"{' and is marked private' if private else ''}.",
                      "Editors and games add private chunks for their own use. A private chunk can also hold any other data.",
                      "Check the chunk in the Hex viewer.", offset=pos, length=length + 12, chunk=name)
        pos += 12 + length
        if ctype == b"IEND":
            seen_iend = True
            break
    a.meta("idat_bytes", idat_total)
    if count >= MAX_CHUNKS:
        a.warn("The chunk limit was reached, so later chunks were not read.")
    if not seen_iend:
        a.add("png.no_iend", "The IEND chunk is missing", "structural_anomaly", "low", "medium", "png chunk walk",
              "The file ends without a final IEND chunk.", "Truncated downloads look the same.",
              "Compare with the original copy if one exists.")
    elif pos < size:
        a.trailing("png", pos, data[pos:], expected="the IEND chunk", method="png chunk walk")


# ---------------------------------------------------------------------------------------------- JPEG -----
_JPEG_MARKER = re.compile(rb"\xff[^\x00\xd0-\xd7\xff]")
SOF_MARKERS = set(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}


def analyze_jpeg(data: bytes, a: Analysis) -> None:
    size = len(data)
    pos = 2
    a.region(0, 2, "header", "Start of image")
    segments = 0
    ended = False
    while pos < size and segments < MAX_CHUNKS:
        a.deadline.check()
        if data[pos] != 0xFF:
            a.add("jpeg.bad_marker", "Unexpected bytes between JPEG segments", "structural_anomaly", "medium", "medium",
                  "jpeg segment walk", f"Offset {pos} should start a segment marker but holds 0x{data[pos]:02x}.",
                  "A damaged file looks the same.", "Check the bytes in the Hex viewer.", offset=pos)
            a.region(pos, size - pos, "unparsed", "Unreadable after an unexpected byte")
            a.parse_failed = True
            return
        while pos < size and data[pos] == 0xFF:
            pos += 1
        if pos >= size:
            break
        marker = data[pos]
        pos += 1
        start = pos - 2
        segments += 1
        if marker == 0xD9:
            ended = True
            a.region(start, 2, "marker", "End of image")
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7 or marker == 0xD8:
            a.region(start, 2, "marker", f"Marker 0x{marker:02x}")
            continue
        if pos + 2 > size:
            break
        length = u16(data, pos)
        if length < 2 or pos + length > size:
            a.add("jpeg.truncated_segment", "A segment runs past the end of the file", "structural_anomaly", "medium", "high",
                  "jpeg segment walk", f"The segment 0xFF{marker:02X} at offset {start} claims {length} bytes.",
                  "A truncated download looks the same.", "Compare with the original copy if one exists.", offset=start)
            a.region(start, size - start, "unparsed", "Unreadable after a bad segment length")
            a.parse_failed = True
            return
        body = data[pos + 2:pos + length]
        label = f"APP{marker - 0xE0}" if 0xE0 <= marker <= 0xEF else ("Comment" if marker == 0xFE else f"Segment 0x{marker:02x}")
        a.region(start, length + 2, "segment", label)
        if marker in SOF_MARKERS and len(body) >= 6:
            a.meta("precision", body[0])
            a.meta("height", u16(body, 1))
            a.meta("width", u16(body, 3))
            a.meta("components", body[5])
            a.meta("progressive", marker in (0xC2, 0xC6, 0xCA, 0xCE))
        elif marker == 0xE0 and body.startswith(b"JFIF\x00"):
            a.meta("jfif_version", f"{body[5]}.{body[6]:02d}" if len(body) > 6 else "")
        elif marker == 0xE1 and body.startswith(b"Exif\x00\x00"):
            parse_tiff(body[6:], a, base=pos + 2 + 6, source="JPEG EXIF")
        elif marker == 0xFE:
            text = clean(body, 200)
            a.meta("comment", text)
            if len(body) > 512:
                a.add("jpeg.large_comment", "Unusually large JPEG comment", "structural_anomaly", "low", "medium",
                      "jpeg segment walk", f"A comment segment holds {len(body)} bytes.",
                      "Some software writes long comments. A comment can also hold any other text or data.",
                      "Read it in the Metadata tab.", offset=start, length=length + 2)
        elif 0xE2 <= marker <= 0xEF and len(body) >= 1024:
            ident = clean(body.split(b"\x00", 1)[0], 40)
            a.meta(f"app{marker - 0xE0}", ident)
            if not (marker == 0xE2 and ident.startswith("ICC_PROFILE")):
                a.add("jpeg.large_app", f"Large {label} segment", "structural_anomaly", "low", "low", "jpeg segment walk",
                      f"The {label} segment ('{ident}') holds {len(body)} bytes.",
                      "Cameras, editors and publishing tools store maker data this way. It can also hold any other bytes.",
                      "Check the segment in the Hex viewer.", offset=start, length=length + 2)
        pos += length
        if marker == 0xDA:  # start of scan: entropy-coded data until the next real marker
            nxt = _JPEG_MARKER.search(data, pos)
            end = nxt.start() if nxt else size
            a.region(pos, end - pos, "image_data", "Compressed image data")
            pos = end
    if not ended:
        a.add("jpeg.no_eoi", "The end-of-image marker is missing", "structural_anomaly", "low", "medium", "jpeg segment walk",
              "The file ends without an end-of-image marker.", "Truncated downloads and some cameras do this.",
              "Compare with the original copy if one exists.")
    elif pos < size:
        a.trailing("jpeg", pos, data[pos:], expected="the end-of-image marker", method="jpeg segment walk")


# ----------------------------------------------------------------------------------------------- BMP ------
def analyze_bmp(data: bytes, a: Analysis) -> None:
    size = len(data)
    declared = u32(data, 2, "little")
    reserved = data[6:10]
    offset = u32(data, 10, "little")
    dib = u32(data, 14, "little")
    a.region(0, 14, "header", "File header")
    if dib not in (12, 40, 52, 56, 64, 108, 124) or size < 14 + dib:
        a.add("bmp.bad_header", "The BMP header is not valid", "inconclusive", "low", "medium", "bmp header check",
              f"The bitmap header size field holds {dib}.", "This engine understands the common BMP headers only.",
              "Open the file in the Hex viewer.")
        a.parse_failed = True
        return
    a.region(14, dib, "header", "Bitmap header")
    if dib == 12:
        width, height, bpp, comp, colors = u16(data, 18, "little"), u16(data, 20, "little"), u16(data, 24, "little"), 0, 0
    else:
        width = int.from_bytes(data[18:22], "little", signed=True)
        height = int.from_bytes(data[22:26], "little", signed=True)
        bpp = u16(data, 28, "little")
        comp, colors = u32(data, 30, "little"), u32(data, 46, "little")
    a.meta("width", width)
    a.meta("height", abs(height))
    a.meta("bits_per_pixel", bpp)
    a.meta("compression", comp)
    if reserved != b"\x00\x00\x00\x00":
        a.add("bmp.reserved_used", "Reserved header bytes are not zero", "structural_anomaly", "low", "medium",
              "bmp header check", f"Four reserved bytes at offset 6 hold {reserved.hex()}.",
              "Some programs store a value there. The standard says it should be zero, and it is a known place to hide a small value.",
              "Check the bytes in the Hex viewer.", offset=6, length=4)
    palette_end = 14 + dib + (colors if colors else ((1 << bpp) if 0 < bpp <= 8 else 0)) * (3 if dib == 12 else 4)
    if offset > palette_end and offset <= size:
        gap = data[palette_end:offset]
        if any(gap):
            a.region(palette_end, len(gap), "gap", "Unexplained bytes before the pixels")
            a.add("bmp.gap_data", "Non-zero bytes between the header and the pixels", "structural_anomaly", "medium", "high",
                  "bmp layout check", f"{len(gap)} bytes before the pixel data are not zero.",
                  "Some writers put a colour profile or padding there.", "Check the bytes in the Hex viewer.",
                  offset=palette_end, length=len(gap))
    if comp in (0, 3) and width and height:
        row = ((abs(width) * bpp + 31) // 32) * 4
        expected_end = offset + row * abs(height)
        a.region(offset, min(row * abs(height), max(size - offset, 0)), "image_data", "Pixel data")
        if expected_end < size:
            a.trailing("bmp", expected_end, data[expected_end:], expected="the pixel data", method="bmp layout check")
        elif expected_end > size:
            a.add("bmp.truncated", "The pixel data is shorter than the header says", "structural_anomaly", "low", "medium",
                  "bmp layout check", f"The header needs {expected_end} bytes, the file has {size}.", "Truncation looks the same.",
                  "Compare with the original copy if one exists.")
    else:
        a.region(offset, max(size - offset, 0), "image_data", "Pixel data (compressed)")
        a.warn("Compressed BMP data is not measured, so data after the pixels cannot be told apart.")
    if declared and declared != size and not (declared < size and comp not in (0, 3)):
        a.add("bmp.size_mismatch", "The declared file size differs from the real size", "structural_anomaly", "low", "medium",
              "bmp header check", f"The header says {declared} bytes, the file has {size}.",
              "Many programs write this field wrongly.", "Check for appended data.", offset=2, length=4)


# ------------------------------------------------------------------------------------------ TIFF / EXIF ---
TEXT_TAGS = {270: "image_description", 271: "make", 272: "model", 305: "software", 306: "date_time", 315: "artist", 33432: "copyright"}
TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4, 16: 8}
MAX_IFDS = 8
MAX_ENTRIES = 500


def parse_tiff(buf: bytes, a: Analysis, base: int = 0, source: str = "TIFF", track: list[int] | None = None) -> None:
    """Read the tag tables of a TIFF or EXIF block. ``track`` collects the highest byte any table or value uses."""
    if len(buf) < 8 or buf[:2] not in (b"II", b"MM"):
        return
    order: Literal["little", "big"] = "little" if buf[:2] == b"II" else "big"
    if u16(buf, 2, order) != 42:
        return
    queue = [u32(buf, 4, order)]
    seen: set[int] = set()
    done = 0
    gps = False
    while queue and done < MAX_IFDS:
        a.deadline.check()
        ifd = queue.pop(0)
        if ifd in seen or ifd < 8 or ifd + 2 > len(buf):
            continue
        seen.add(ifd)
        done += 1
        count = min(u16(buf, ifd, order), MAX_ENTRIES)
        end_table = ifd + 2 + count * 12 + 4
        if track is not None:
            track.append(min(end_table, len(buf)))
        for i in range(count):
            e = ifd + 2 + i * 12
            if e + 12 > len(buf):
                break
            tag, typ, cnt = u16(buf, e, order), u16(buf, e + 2, order), u32(buf, e + 4, order)
            width = TYPE_SIZE.get(typ, 1) * cnt
            value_at = e + 8 if width <= 4 else u32(buf, e + 8, order)
            if width > 4 and track is not None and value_at + width <= len(buf):
                track.append(value_at + width)
            if tag in TEXT_TAGS and typ == 2 and 0 < width <= 1024 and value_at + width <= len(buf):
                a.meta(f"exif:{TEXT_TAGS[tag]}", clean(buf[value_at:value_at + width].split(b"\x00")[0], 120))
            elif tag in (34665, 40965) and typ == 4:
                queue.append(u32(buf, e + 8, order))
            elif tag == 34853:
                gps = True
                queue.append(u32(buf, e + 8, order))
            elif tag in (0x927C, 0x9286) and width >= 1:
                name = "maker_note" if tag == 0x927C else "user_comment"
                a.meta(f"exif:{name}_bytes", width)
                if width > 8192:
                    a.add("exif.large_" + name, f"Large EXIF {name.replace('_', ' ')}", "structural_anomaly", "low", "low",
                          "exif table walk", f"The {name.replace('_', ' ')} holds {width} bytes.",
                          "Cameras store proprietary maker data there. It can also hold any other bytes.",
                          "Check the bytes in the Hex viewer.", offset=base + value_at if value_at else None, length=width)
            elif tag in (273, 324) and track is not None:
                pass
            elif tag in (0x0201, 0x0202):
                a.meta("exif:has_thumbnail", True)
        nxt = u32(buf, ifd + 2 + count * 12, order) if ifd + 2 + count * 12 + 4 <= len(buf) else 0
        if nxt:
            queue.append(nxt)
    if gps:
        a.meta("exif:gps_present", True)
        a.add("exif.gps", "Location data is present", "structural_anomaly", "info", "high", "exif table walk",
              f"The {source} block contains GPS tags.", "This is a privacy note, not a sign of hidden data.",
              "Remove location data before sharing the file if that matters.")


def analyze_tiff(data: bytes, a: Analysis) -> None:
    order: Literal["little", "big"] = "little" if data[:2] == b"II" else "big"
    track: list[int] = [8]
    a.region(0, 8, "header", "TIFF header")
    # Strip and tile data are referenced by offset/length tables, so walk the first IFDs for them.
    queue = [u32(data, 4, order)]
    seen: set[int] = set()
    while queue and len(seen) < MAX_IFDS:
        a.deadline.check()
        ifd = queue.pop(0)
        if ifd in seen or ifd < 8 or ifd + 2 > len(data):
            continue
        seen.add(ifd)
        count = min(u16(data, ifd, order), MAX_ENTRIES)
        a.region(ifd, 2 + count * 12 + 4, "ifd", f"Tag table at {ifd}")
        offsets: list[int] = []
        counts: list[int] = []
        for i in range(count):
            e = ifd + 2 + i * 12
            if e + 12 > len(data):
                break
            tag, typ, cnt = u16(data, e, order), u16(data, e + 2, order), u32(data, e + 4, order)
            if tag == 256:
                a.meta("width", u32(data, e + 8, order) if typ == 4 else u16(data, e + 8, order))
            elif tag == 257:
                a.meta("height", u32(data, e + 8, order) if typ == 4 else u16(data, e + 8, order))
            elif tag in (273, 324, 279, 325) and cnt <= 100_000:
                step = TYPE_SIZE.get(typ, 4)
                where = e + 8 if step * cnt <= 4 else u32(data, e + 8, order)
                if where + step * cnt > len(data):
                    continue
                values = [int.from_bytes(data[where + k * step:where + (k + 1) * step], order) for k in range(cnt)]
                (offsets if tag in (273, 324) else counts).extend(values)
        for off, ln in zip(offsets, counts):
            if off + ln <= len(data):
                track.append(off + ln)
        if offsets and counts:
            a.region(min(offsets), min(max(o + c for o, c in zip(offsets, counts)), len(data)) - min(offsets), "image_data", "Pixel data")
        nxt = u32(data, ifd + 2 + count * 12, order) if ifd + 2 + count * 12 + 4 <= len(data) else 0
        if nxt:
            queue.append(nxt)
    parse_tiff(data, a, base=0, source="TIFF", track=track)
    last = max(track)
    if len(data) - last > 16:
        a.trailing("tiff", last, data[last:], expected="the last byte any tag table or pixel strip points to",
                   method="tiff offset walk")
