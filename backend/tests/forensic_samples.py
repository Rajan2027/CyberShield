"""Benign synthetic samples with known structure. Each builder documents what a correct analysis must find."""
from __future__ import annotations

import io
import random
import struct
import wave
import zipfile

from PIL import Image


def _img(fmt: str, size=(64, 64)) -> bytes:
    """Deterministic pixels (seeded), so building the same sample twice gives identical bytes."""
    rng = random.Random(f"{fmt}-{size}")
    pixels = bytes((x * 7 + y * 3 + rng.randrange(24)) % 256 for y in range(size[1]) for x in range(size[0]) for _ in range(3))
    buf = io.BytesIO()
    Image.frombytes("RGB", size, pixels).save(buf, fmt)
    return buf.getvalue()


def png(extra: bytes = b"") -> bytes:
    return _img("PNG") + extra


def jpeg(extra: bytes = b"") -> bytes:
    return _img("JPEG") + extra


def bmp(extra: bytes = b"") -> bytes:
    return _img("BMP", (32, 32)) + extra


def tiff(extra: bytes = b"") -> bytes:
    return _img("TIFF", (32, 32)) + extra


def zip_bytes(name: str = "note.txt") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(name, "hello hello hello")
    return buf.getvalue()


def fake_pe() -> bytes:
    """A DOS header that points to a PE signature. Not a program: it has no code."""
    body = bytearray(256)
    body[0:2] = b"MZ"
    struct.pack_into("<I", body, 0x3C, 0x80)
    body[0x80:0x84] = b"PE\x00\x00"
    return bytes(body)


def png_chunk(ctype: bytes, body: bytes) -> bytes:
    import zlib
    return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body) & 0xFFFFFFFF)


def png_with_chunk(ctype: bytes, body: bytes) -> bytes:
    """A valid PNG with one extra chunk placed before IEND."""
    data = png()
    iend = data.rfind(b"IEND") - 4
    return data[:iend] + png_chunk(ctype, body) + data[iend:]


def wav(extra: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(struct.pack("<800h", *[(i * 37) % 2000 - 1000 for i in range(800)]))
    return buf.getvalue() + extra


def riff_chunk(cid: bytes, body: bytes) -> bytes:
    return cid + struct.pack("<I", len(body)) + body + (b"\x00" if len(body) & 1 else b"")


def wav_with_junk(junk: bytes) -> bytes:
    fmt = riff_chunk(b"fmt ", struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16))
    data = riff_chunk(b"data", b"\x01\x00" * 400)
    body = b"WAVE" + fmt + riff_chunk(b"JUNK", junk) + data
    return b"RIFF" + struct.pack("<I", len(body)) + body


def avi(extra: bytes = b"", junk: bytes = b"\x00" * 64) -> bytes:
    avih = riff_chunk(b"avih", struct.pack("<IIIIIIIIIIIIII", 40000, 0, 0, 0x10, 5, 0, 1, 0, 64, 48, 0, 0, 0, 0))
    hdrl = b"LIST" + struct.pack("<I", 4 + len(avih)) + b"hdrl" + avih
    frames = b"".join(riff_chunk(b"00dc", bytes(30)) for _ in range(5))
    movi = b"LIST" + struct.pack("<I", 4 + len(frames)) + b"movi" + frames
    idx1 = riff_chunk(b"idx1", bytes(16 * 5))
    body = b"AVI " + hdrl + riff_chunk(b"JUNK", junk) + movi + idx1
    return b"RIFF" + struct.pack("<I", len(body)) + body + extra


def _syncsafe(n: int) -> bytes:
    return bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])


def mp3(frames: int = 12, extra: bytes = b"", id3v1: bool = False, gap: bytes = b"", id3_padding: bytes = b"\x00" * 64,
        geob: int = 0) -> bytes:
    title = b"TIT2" + struct.pack(">I", 6) + b"\x00\x00" + b"\x00Hello"
    big = b""
    if geob:
        body = b"\x00text/plain\x00name\x00desc\x00" + b"Z" * geob
        big = b"GEOB" + struct.pack(">I", len(body)) + b"\x00\x00" + body
    tag_body = title + big + id3_padding
    tag = b"ID3\x03\x00\x00" + _syncsafe(len(tag_body)) + tag_body
    frame = b"\xff\xfb\x90\x00" + bytes(413)  # MPEG-1 layer III, 128 kbit/s, 44.1 kHz, no padding: 417 bytes
    out = tag + frame * (frames // 2) + gap + frame * (frames - frames // 2)
    if id3v1:
        out += b"TAG" + bytes(125)
    return out + extra


def flac(padding: bytes = b"\x00" * 100, extra: bytes = b"") -> bytes:
    packed = (44100 << 44) | (1 << 41) | (15 << 36) | 44100
    info = struct.pack(">HHII", 4096, 4096, 0, 0)[:10] + struct.pack(">Q", packed) + bytes(16)
    head = b"fLaC" + bytes([0x00]) + len(info).to_bytes(3, "big") + info
    head += bytes([0x81]) + len(padding).to_bytes(3, "big") + padding
    return head + b"\xff\xf8\x69\x18" + bytes(range(200)) + extra


def mp4_box(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + kind + body


def mp4(extra: bytes = b"", free: bytes = bytes(16)) -> bytes:
    mvhd = bytearray(100)
    struct.pack_into(">II", mvhd, 12, 1000, 5000)
    moov = mp4_box(b"moov", mp4_box(b"mvhd", bytes(mvhd)))
    ftyp = mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2")
    return ftyp + moov + mp4_box(b"free", free) + mp4_box(b"mdat", bytes(range(256)) * 4) + extra


def pdf(catalog_extra: str = "", tail: bytes = b"") -> bytes:
    text = (
        "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R " + catalog_extra + ">>\nendobj\n"
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        "3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n"
        "4 0 obj\n<< /Title (Sample) /Producer (Test) >>\nendobj\n"
        "trailer\n<< /Root 1 0 R /Info 4 0 R >>\n%%EOF\n")
    return text.encode("latin-1") + tail


ALL_CLEAN = {
    "png": png, "jpeg": jpeg, "bmp": bmp, "tiff": tiff, "wav": wav, "avi": avi, "mp3": mp3, "flac": flac, "mp4": mp4, "pdf": pdf,
}
