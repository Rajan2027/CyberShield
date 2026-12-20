"""Structure readers for WAV, AVI, MP3, FLAC and MP4. They read container structure and never decode audio or video."""
from __future__ import annotations

from backend.stego_forensics.common import MAX_CHUNKS, Analysis, clean, u16, u32, u64

LARGE_UNKNOWN = 1024


# ------------------------------------------------------------------------------------------- RIFF -------
def _check_padding_chunk(a: Analysis, kind: str, name: str, body: bytes, offset: int) -> None:
    if len(body) >= 8 and any(body):
        nonzero = sum(1 for b in body if b)
        a.add(f"{kind}.padding_content", f"{name.strip()} chunk holds data", "structural_anomaly",
              "medium" if nonzero >= 16 else "low", "medium", "riff chunk walk",
              f"The '{name.strip()}' chunk is meant to be padding, but {nonzero} of its {len(body)} bytes are not zero.",
              "Some recording tools write notes or reserved headers into padding chunks.",
              "Check the chunk in the Hex viewer.", offset=offset, length=len(body) + 8)


def _riff_info(a: Analysis, body: bytes) -> None:
    pos = 4
    while pos + 8 <= len(body):
        tag, size = body[pos:pos + 4], u32(body, pos + 4, "little")
        value = body[pos + 8:pos + 8 + size]
        a.meta(f"info:{clean(tag, 4)}", clean(value.split(b"\x00")[0], 120))
        pos += 8 + size + (size & 1)


def _walk_riff(data: bytes, a: Analysis, pos: int, end: int, depth: int, kind: str, counter: list[int]) -> None:
    while pos + 8 <= end and counter[0] < MAX_CHUNKS:
        a.deadline.check()
        cid = data[pos:pos + 4]
        size = u32(data, pos + 4, "little")
        name = cid.decode("latin-1", "replace")
        body_start = pos + 8
        body_end = body_start + size
        counter[0] += 1
        if body_end > end:
            a.add(f"{kind}.truncated_chunk", f"The '{clean(name, 4)}' chunk runs past the end", "structural_anomaly", "low",
                  "medium", "riff chunk walk", f"The chunk at offset {pos} claims {size} bytes but only {end - body_start} remain.",
                  "A truncated recording or a streaming writer looks the same.", "Compare with the original copy if one exists.",
                  offset=pos)
            a.region(pos, end - pos, "unparsed", "Unreadable after a bad chunk size")
            return
        body = data[body_start:body_end]
        if cid in (b"LIST", b"RIFF") and size >= 4:
            list_type = data[body_start:body_start + 4]
            a.region(pos, size + 8, "list", f"{name} {clean(list_type, 4)}")
            if list_type == b"INFO":
                _riff_info(a, body)
            elif list_type == b"movi":
                inner = body_start + 4
                frames = 0
                while inner + 8 <= body_end and frames < 500_000:
                    frames += 1
                    inner += 8 + u32(data, inner + 4, "little") + (u32(data, inner + 4, "little") & 1)
                a.meta("movi_chunks", frames)
                a.region(body_start + 4, size - 4, "media_data", "Video and audio frames")
            elif depth < 4:
                _walk_riff(data, a, body_start + 4, body_end, depth + 1, kind, counter)
        else:
            _riff_leaf(data, a, kind, cid, name, body, pos, size)
        pos = body_end + (size & 1)
    return


def _riff_leaf(data: bytes, a: Analysis, kind: str, cid: bytes, name: str, body: bytes, pos: int, size: int) -> None:
    if cid == b"fmt " and size >= 16:
        a.region(pos, size + 8, "chunk", "Audio format")
        a.meta("format_tag", u16(body, 0, "little"))
        a.meta("channels", u16(body, 2, "little"))
        a.meta("sample_rate", u32(body, 4, "little"))
        a.meta("bits_per_sample", u16(body, 14, "little"))
    elif cid == b"data":
        a.region(pos, size + 8, "media_data", "Audio samples")
        a.meta("data_bytes", size)
    elif cid in (b"JUNK", b"junk", b"PAD ", b"pad "):
        a.region(pos, size + 8, "padding", name.strip())
        _check_padding_chunk(a, kind, name, body, pos)
    elif cid == b"avih" and size >= 40:
        a.region(pos, size + 8, "chunk", "AVI main header")
        a.meta("microseconds_per_frame", u32(body, 0, "little"))
        a.meta("total_frames", u32(body, 16, "little"))
        a.meta("width", u32(body, 32, "little"))
        a.meta("height", u32(body, 36, "little"))
    elif cid == b"strh" and size >= 8:
        a.region(pos, size + 8, "chunk", "Stream header")
        a.meta(f"stream:{clean(body[0:4], 4)}", clean(body[4:8], 4))
    elif cid == b"idx1":
        a.region(pos, size + 8, "index", "Frame index")
    else:
        a.region(pos, size + 8, "chunk", name)
        if cid not in (b"fact", b"cue ", b"smpl", b"bext", b"iXML", b"id3 ", b"strf", b"strd", b"strn", b"vprp", b"dmlh",
                       b"IDIT", b"inst", b"plst", b"labl", b"note", b"ltxt", b"slnt", b"wavl") and size >= LARGE_UNKNOWN:
            a.add(f"{kind}.unknown_chunk", f"Unknown '{clean(name, 4)}' chunk", "structural_anomaly", "low", "low",
                  "riff chunk walk", f"A '{clean(name, 4)}' chunk of {size} bytes is not one this engine knows.",
                  "Recording and editing tools add many private chunks. Any bytes can also be stored in one.",
                  "Check the chunk in the Hex viewer.", offset=pos, length=size + 8)


def analyze_riff(data: bytes, a: Analysis, kind: str) -> None:
    size = len(data)
    a.region(0, 12, "header", "RIFF header")
    declared_end = 8 + u32(data, 4, "little")
    end = min(declared_end, size)
    if declared_end > size and declared_end != 0xFFFFFFFF + 8:
        a.add(f"{kind}.riff_size", "The declared size is larger than the file", "structural_anomaly", "low", "medium",
              "riff header check", f"The header declares {declared_end} bytes, the file has {size}.",
              "Truncated files and streaming writers look the same.", "Compare with the original copy if one exists.")
    _walk_riff(data, a, 12, end, 0, kind, [0])
    pos = end
    while kind == "avi" and data[pos:pos + 4] == b"RIFF" and data[pos + 8:pos + 12] == b"AVIX" and pos + 8 <= size:
        extra_end = min(pos + 8 + u32(data, pos + 4, "little"), size)
        a.region(pos, extra_end - pos, "list", "RIFF AVIX (extra segment)")
        pos = extra_end
    if pos < size and not (size - pos == 1 and data[pos] == 0):
        a.trailing(kind, pos, data[pos:], expected="the declared end of the RIFF container", method="riff size check")


# ------------------------------------------------------------------------------------------- MP3 --------
BITRATES = {
    ("1", 3): [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
    ("1", 2): [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
    ("1", 1): [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
    ("2", 1): [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
    ("2", 2): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    ("2", 3): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
}
RATES = {"1": [44100, 48000, 32000], "2": [22050, 24000, 16000], "2.5": [11025, 12000, 8000]}


def mpeg_header(data: bytes, pos: int) -> dict | None:
    if pos + 4 > len(data) or data[pos] != 0xFF or (data[pos + 1] & 0xE0) != 0xE0:
        return None
    version = {0: "2.5", 2: "2", 3: "1"}.get((data[pos + 1] >> 3) & 3)
    layer = {1: 3, 2: 2, 3: 1}.get((data[pos + 1] >> 1) & 3)
    br_idx, sr_idx, pad = data[pos + 2] >> 4, (data[pos + 2] >> 2) & 3, (data[pos + 2] >> 1) & 1
    if version is None or layer is None or br_idx in (0, 15) or sr_idx == 3:
        return None
    table = BITRATES[("1" if version == "1" else "2", layer)]
    bitrate, rate = table[br_idx], RATES[version][sr_idx]
    if layer == 1:
        length = (12 * bitrate * 1000 // rate + pad) * 4
        samples = 384
    elif layer == 2 or version == "1":
        length = 144 * bitrate * 1000 // rate + pad
        samples = 1152
    else:
        length = 72 * bitrate * 1000 // rate + pad
        samples = 576
    return {"length": length, "bitrate": bitrate, "rate": rate, "samples": samples, "version": version, "layer": layer}


def _syncsafe(raw: bytes) -> int:
    return ((raw[0] & 0x7F) << 21) | ((raw[1] & 0x7F) << 14) | ((raw[2] & 0x7F) << 7) | (raw[3] & 0x7F)


def _id3v2(data: bytes, a: Analysis) -> int:
    """Read the ID3v2 tag at the start of the file and return the offset where audio begins."""
    if data[:3] != b"ID3" or len(data) < 10:
        return 0
    version, flags = data[3], data[5]
    size = _syncsafe(data[6:10])
    tag_end = min(10 + size, len(data))
    footer = 10 if flags & 0x10 else 0
    a.region(0, tag_end + footer, "tag", f"ID3v2.{version} tag")
    a.meta("id3_version", f"2.{version}")
    pos = 10
    if flags & 0x40 and version >= 3 and pos + 4 <= tag_end:
        pos += (_syncsafe(data[pos:pos + 4]) if version == 4 else 4 + u32(data, pos))
    frames = 0
    id_len, size_len, header = (3, 3, 6) if version == 2 else (4, 4, 10)
    while pos + header <= tag_end and frames < 500:
        a.deadline.check()
        fid = data[pos:pos + id_len]
        if fid[0] == 0:
            break
        if not all(65 <= c <= 90 or 48 <= c <= 57 for c in fid):
            a.add("id3.bad_frame", "An ID3 frame has an invalid name", "structural_anomaly", "low", "medium", "id3 frame walk",
                  f"The frame at offset {pos} does not start with a valid name.", "A damaged tag looks the same.",
                  "Check the bytes in the Hex viewer.", offset=pos)
            break
        raw = data[pos + id_len:pos + id_len + size_len]
        fsize = _syncsafe(raw) if version == 4 else int.from_bytes(raw, "big")
        body = data[pos + header:pos + header + fsize]
        if pos + header + fsize > tag_end:
            a.warn("An ID3 frame runs past the end of the tag.")
            break
        name = fid.decode("latin-1")
        a.region(pos, header + fsize, "frame", f"ID3 {name}")
        frames += 1
        if name.startswith("T") and name != "TXXX" and body:
            a.meta(f"id3:{name}", clean(body[1:].replace(b"\x00", b""), 120))
        elif name in ("APIC", "PIC"):
            _id3_picture(a, body, pos, version)
        elif name in ("PRIV", "GEOB", "GEO") and fsize >= LARGE_UNKNOWN:
            owner = clean(body[1:60].split(b"\x00")[0] if name != "PRIV" else body[:60].split(b"\x00")[0], 40)
            a.add(f"id3.large_{name.lower()}", f"Large ID3 {name} frame", "structural_anomaly", "low", "medium",
                  "id3 frame walk", f"A {name} frame holds {fsize} bytes (owner or type: '{owner}').",
                  "Software stores private settings and attached files in these frames on purpose. They can hold any bytes.",
                  "Check the frame in the Hex viewer.", offset=pos, length=header + fsize)
        pos += header + fsize
    rest = data[pos:tag_end]
    if rest and any(rest):
        a.add("id3.padding_content", "Non-zero bytes in the ID3 tag padding", "structural_anomaly", "medium", "medium",
              "id3 frame walk", f"{sum(1 for b in rest if b)} bytes of the space after the last frame are not zero.",
              "Tag editors sometimes leave stale bytes behind after rewriting a tag.", "Check the bytes in the Hex viewer.",
              offset=pos, length=len(rest))
    return tag_end + footer


def _id3_picture(a: Analysis, body: bytes, pos: int, version: int) -> None:
    if len(body) < 8:
        return
    enc = body[0]
    if version == 2:
        mime_end, mime = 4, ("image/" + clean(body[1:4], 3).lower())
    else:
        mime_end = body.find(b"\x00", 1)
        if mime_end < 0:
            return
        mime = clean(body[1:mime_end], 40)
        mime_end += 1
    cursor = mime_end + 1  # picture type byte
    term = b"\x00\x00" if enc in (1, 2) else b"\x00"
    cut = body.find(term, cursor)
    image = body[(cut + len(term)) if cut >= 0 else cursor:]
    a.meta("id3:cover_art", f"{mime}, {len(image)} bytes")
    is_png, is_jpeg = image.startswith(b"\x89PNG"), image.startswith(b"\xff\xd8\xff")
    if image and not (is_png or is_jpeg or image.startswith((b"GIF8", b"BM"))):
        a.add("id3.cover_not_image", "Cover art frame does not hold an image", "structural_anomaly", "medium", "medium",
              "id3 frame walk", f"The picture frame says '{mime}' but its {len(image)} bytes do not start like an image.",
              "A few tools store pictures in unusual encodings.", "Check the frame in the Hex viewer.", offset=pos, length=len(body))


def analyze_mp3(data: bytes, a: Analysis) -> None:
    size = len(data)
    start = _id3v2(data, a)
    pos = start
    probe = pos
    while probe < min(size, start + 65536) and mpeg_header(data, probe) is None:
        probe += 1
    if probe >= size or mpeg_header(data, probe) is None:
        a.add("mp3.no_frames", "No MPEG audio frames were found", "inconclusive", "low", "medium", "mpeg frame walk",
              "The file starts like MP3 audio but no valid audio frame was found.", "A damaged or unusual file looks the same.",
              "Open the file in the Hex viewer.")
        a.parse_failed = True
        return
    if probe > pos:
        a.region(pos, probe - pos, "gap", "Bytes before the first audio frame")
        if any(data[pos:probe]):
            a.add("mp3.leading_gap", "Unexplained bytes before the first audio frame", "structural_anomaly", "low", "medium",
                  "mpeg frame walk", f"{probe - pos} non-zero bytes sit between the tag and the first audio frame.",
                  "Some encoders leave junk there.", "Check the bytes in the Hex viewer.", offset=pos, length=probe - pos)
    pos = probe
    audio_start = pos
    frames, samples, gap_bytes, gaps, rate, bitrates = 0, 0, 0, 0, 0, set()
    gap_nonzero = False
    while pos + 4 <= size and frames < 400_000:
        a.deadline.check()
        hdr = mpeg_header(data, pos)
        if hdr and hdr["length"] > 4:
            frames += 1
            samples += hdr["samples"]
            rate = hdr["rate"]
            bitrates.add(hdr["bitrate"])
            pos += hdr["length"]
            continue
        found = None
        for cand in range(pos + 1, min(size - 4, pos + 8192)):
            h2 = mpeg_header(data, cand)
            if h2 and h2["length"] > 4 and (cand + h2["length"] >= size or mpeg_header(data, cand + h2["length"])):
                found = cand
                break
        if found is None:
            break
        gaps += 1
        gap_bytes += found - pos
        gap_nonzero = gap_nonzero or any(data[pos:found])
        a.region(pos, found - pos, "gap", "Bytes between audio frames")
        pos = found
    pos = min(pos, size)
    a.region(audio_start, pos - audio_start, "media_data", "MPEG audio frames")
    a.meta("frames", frames)
    a.meta("sample_rate", rate)
    a.meta("duration_seconds", round(samples / rate, 2) if rate else 0)
    a.meta("bitrate_kbps", "variable" if len(bitrates) > 1 else (next(iter(bitrates)) if bitrates else 0))
    if gap_bytes:
        a.add("mp3.frame_gaps", "Bytes between audio frames are not audio", "structural_anomaly",
              "medium" if gap_nonzero and gap_bytes >= 16 else "low", "medium", "mpeg frame walk",
              f"{gaps} gap(s) totalling {gap_bytes} bytes sit between valid audio frames.",
              "Cut-and-join editing and some streaming rips leave small gaps. Gaps can also carry other data.",
              "Check the gaps in the Structure tab.", offset=audio_start, gap_bytes=gap_bytes, gaps=gaps)
    end_audio = pos
    if data[pos:pos + 8] == b"APETAGEX" and pos + 32 <= size:
        flags = u32(data, pos + 20, "little")
        ape_len = u32(data, pos + 12, "little") + (32 if flags & (1 << 31) else 0)
        a.region(pos, min(ape_len, size - pos), "tag", "APE tag")
        pos = min(pos + ape_len, size)
    if size - pos == 128 and data[pos:pos + 3] == b"TAG":
        a.region(pos, 128, "tag", "ID3v1 tag")
        a.meta("id3v1_title", clean(data[pos + 3:pos + 33].split(b"\x00")[0], 30))
        pos = size
    if pos < size:
        a.trailing("mp3", pos, data[pos:], expected="the last audio frame and any tag" if pos == end_audio else "the last tag",
                   method="mpeg frame walk")


# ------------------------------------------------------------------------------------------- FLAC -------
FLAC_BLOCKS = {0: "STREAMINFO", 1: "PADDING", 2: "APPLICATION", 3: "SEEKTABLE", 4: "VORBIS_COMMENT", 5: "CUESHEET", 6: "PICTURE"}


def analyze_flac(data: bytes, a: Analysis) -> None:
    size = len(data)
    pos = 0
    if data[:3] == b"ID3":
        pos = 10 + _syncsafe(data[6:10])
        a.region(0, pos, "tag", "ID3v2 tag before the FLAC stream")
    a.region(pos, 4, "header", "FLAC marker")
    pos += 4
    last = False
    blocks = 0
    while not last and pos + 4 <= size and blocks < 1000:
        a.deadline.check()
        head = data[pos]
        last, btype = bool(head & 0x80), head & 0x7F
        blen = int.from_bytes(data[pos + 1:pos + 4], "big")
        body = data[pos + 4:pos + 4 + blen]
        if pos + 4 + blen > size:
            a.add("flac.truncated_block", "A metadata block runs past the end", "structural_anomaly", "medium", "high",
                  "flac block walk", f"A {FLAC_BLOCKS.get(btype, 'unknown')} block at offset {pos} claims {blen} bytes.",
                  "A truncated download looks the same.", "Compare with the original copy if one exists.", offset=pos)
            a.parse_failed = True
            return
        name = FLAC_BLOCKS.get(btype, f"type {btype}")
        a.region(pos, 4 + blen, "block", name)
        blocks += 1
        if btype == 0 and blen >= 34:
            packed = int.from_bytes(body[10:18], "big")
            a.meta("sample_rate", packed >> 44)
            a.meta("channels", ((packed >> 41) & 7) + 1)
            a.meta("bits_per_sample", ((packed >> 36) & 31) + 1)
            a.meta("total_samples", packed & ((1 << 36) - 1))
        elif btype == 1 and any(body):
            a.add("flac.padding_content", "FLAC padding block holds data", "structural_anomaly", "medium", "high",
                  "flac block walk", f"{sum(1 for b in body if b)} of {blen} bytes in a padding block are not zero.",
                  "The standard says padding is zeros. Some tools leave stale bytes behind.",
                  "Check the block in the Hex viewer.", offset=pos, length=4 + blen)
        elif btype == 2:
            app_id = clean(body[:4], 4)
            a.meta(f"flac:application:{app_id}", blen)
            if blen >= LARGE_UNKNOWN:
                a.add("flac.large_application", "Large application block", "structural_anomaly", "low", "medium",
                      "flac block walk", f"An application block ('{app_id}') holds {blen} bytes.",
                      "Editors such as Audacity store their project data this way. It can also hold any bytes.",
                      "Check the block in the Hex viewer.", offset=pos, length=4 + blen)
        elif btype == 4 and len(body) >= 4:
            vendor_len = u32(body, 0, "little")
            a.meta("flac:vendor", clean(body[4:4 + vendor_len], 80))
            cursor, count = 4 + vendor_len + 4, 0
            total = u32(body, 4 + vendor_len, "little") if len(body) >= 8 + vendor_len else 0
            while count < min(total, 200) and cursor + 4 <= len(body):
                ln = u32(body, cursor, "little")
                text = clean(body[cursor + 4:cursor + 4 + ln], 160)
                if "=" in text:
                    k, _, v = text.partition("=")
                    a.meta(f"flac:{k.upper()}", v)
                cursor += 4 + ln
                count += 1
        elif btype == 6 and len(body) >= 32:
            ptype = u32(body, 0)
            mlen = u32(body, 4)
            dlen = u32(body, 8 + mlen)
            image_at = 8 + mlen + 4 + dlen + 16 + 4
            image = body[image_at:image_at + u32(body, image_at - 4)] if image_at <= len(body) else b""
            a.meta("flac:picture", f"type {ptype}, {len(image)} bytes")
            if image and not image.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM")):
                a.add("flac.picture_not_image", "Picture block does not hold an image", "structural_anomaly", "medium", "medium",
                      "flac block walk", f"A picture block holds {len(image)} bytes that do not start like an image.",
                      "A few tools store pictures in unusual encodings.", "Check the block in the Hex viewer.",
                      offset=pos, length=4 + blen)
        pos += 4 + blen
    a.region(pos, size - pos, "media_data", "Audio frames (not parsed)")
    a.warn("FLAC audio frames are not parsed in this version, so data added after the last frame cannot be told apart.")


# -------------------------------------------------------------------------------------------- MP4 -------
MP4_CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"udta", b"edts", b"dinf", b"mvex", b"moof", b"traf", b"ilst"}
MAX_BOXES = 20_000
COMMON_UUIDS = {"be7acfcb97a942e89c71999491e3afac": "XMP metadata", "6b6840f2 5f244fc5ba39a51bcf0323f3".replace(" ", ""): "Adobe"}


def _walk_mp4(data: bytes, a: Analysis, start: int, end: int, depth: int, parent: bytes, counter: list[int]) -> int:
    pos = start
    while pos + 8 <= end and counter[0] < MAX_BOXES:
        a.deadline.check()
        size = u32(data, pos)
        typ = data[pos + 4:pos + 8]
        hdr = 8
        if size == 1:
            if pos + 16 > end:
                break
            size, hdr = u64(data, pos + 8), 16
        elif size == 0:
            size = end - pos
        counter[0] += 1
        name = typ.decode("latin-1", "replace")
        if size < hdr or pos + size > end:
            a.add("mp4.bad_box", f"A '{clean(name, 4)}' box has an invalid size", "structural_anomaly",
                  "medium" if depth == 0 else "low", "high", "mp4 box walk",
                  f"The box at offset {pos} claims {size} bytes but {end - pos} remain.",
                  "A truncated download looks the same.", "Compare with the original copy if one exists.", offset=pos)
            a.region(pos, end - pos, "unparsed", "Unreadable after a bad box size")
            return -1 if depth == 0 else end
        body_start, body_end = pos + hdr, pos + size
        body = data[body_start:body_end]
        if depth < 8 and (typ in MP4_CONTAINERS or parent == b"ilst"):
            a.region(pos, size, "box", name)
            _walk_mp4(data, a, body_start, body_end, depth + 1, typ, counter)
        elif typ == b"meta" and depth < 8:
            a.region(pos, size, "box", name)
            _walk_mp4(data, a, body_start + 4, body_end, depth + 1, typ, counter)
        else:
            a.region(pos, size, "media_data" if typ == b"mdat" else "box", name)
            _mp4_leaf(a, typ, name, body, pos, size, parent)
        pos = body_end
    return pos


def _mp4_leaf(a: Analysis, typ: bytes, name: str, body: bytes, pos: int, size: int, parent: bytes) -> None:
    if typ == b"ftyp" and len(body) >= 8:
        a.meta("brand", clean(body[:4], 4))
        a.meta("compatible_brands", clean(b" ".join(body[i:i + 4] for i in range(8, min(len(body), 56), 4)), 60))
    elif typ == b"mvhd" and len(body) >= 24:
        v1 = body[0] == 1
        scale = u32(body, 20 if v1 else 12)
        dur = u64(body, 24) if v1 else u32(body, 16)
        a.meta("timescale", scale)
        a.meta("duration_seconds", round(dur / scale, 2) if scale else 0)
    elif typ == b"tkhd" and len(body) >= 84:
        w, h = u32(body, len(body) - 8) >> 16, u32(body, len(body) - 4) >> 16
        if w and h:
            a.meta("width", w)
            a.meta("height", h)
    elif typ == b"hdlr" and len(body) >= 12:
        a.meta("handler:" + str(len([k for k in a.metadata if k.startswith("handler:")])), clean(body[8:12], 4))
    elif typ == b"stsd" and len(body) >= 16:
        a.meta("codec:" + str(len([k for k in a.metadata if k.startswith("codec:")])), clean(body[12:16], 4))
    elif typ == b"data" and parent and len(body) >= 8 and u32(body, 0) == 1:
        a.meta(f"tag:{clean(parent, 4)}", clean(body[8:], 120))
    elif typ in (b"free", b"skip", b"wide") and len(body) >= 16 and any(body):
        nonzero = sum(1 for b in body if b)
        a.add("mp4.free_content", f"'{name}' box holds data", "structural_anomaly", "medium" if nonzero >= 32 else "low", "medium",
              "mp4 box walk", f"The '{name}' box is meant to be padding, but {nonzero} of its {len(body)} bytes are not zero.",
              "Some muxers write encoder names or reserved headers into padding boxes.",
              "Check the box in the Hex viewer.", offset=pos, length=size)
    elif typ == b"uuid" and len(body) >= 16:
        ident = body[:16].hex()
        label = COMMON_UUIDS.get(ident, "unrecognized")
        a.meta("uuid:" + ident[:8], f"{label}, {size} bytes")
        if size >= LARGE_UNKNOWN and label == "unrecognized":
            a.add("mp4.uuid_box", "Large uuid box", "structural_anomaly", "low", "medium", "mp4 box walk",
                  f"A uuid box ({ident}) holds {size} bytes of vendor-specific data.",
                  "Cameras and editing tools use uuid boxes for their own data. They can hold any bytes.",
                  "Check the box in the Hex viewer.", offset=pos, length=size)


def analyze_mp4(data: bytes, a: Analysis) -> None:
    size = len(data)
    end = _walk_mp4(data, a, 0, size, 0, b"", [0])
    if end < 0:
        a.parse_failed = False
        return
    if end < size:
        a.trailing("mp4", end, data[end:], expected="the last complete box", method="mp4 box walk")
