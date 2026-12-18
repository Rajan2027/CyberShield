"""Image steganography for the Steganography Studio: hide a file or message in the least significant bits
of a lossless image, take it back out, and look for signs that an image carries hidden data.

Everything here is educational and local. Hiding is not encryption, so a password is offered: with one,
the payload is sealed with AES-256-GCM (key from scrypt) before it is hidden. LSB hiding survives only
lossless formats (PNG, BMP); JPEG compression or a re-upload to most social networks destroys it.

Embedded layout, written into the low bits of the red, green and blue samples in reading order:

    "CSG1" | flags (1) | length (4, big endian) | body (length bytes)

The body is ``name_len (1) | name | data``. With a password it is ``salt (16) | nonce (12) | ciphertext+tag``.
"""
from __future__ import annotations

import base64
import io
import math
import os
import struct
from collections import Counter

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"CSG1"
HEADER_LEN = 9
FLAG_ENCRYPTED = 1
SALT_LEN, NONCE_LEN, TAG_LEN = 16, 12, 16
ENCRYPTION_OVERHEAD = SALT_LEN + NONCE_LEN + TAG_LEN
MAX_PIXELS = 25_000_000
MAX_PAYLOAD = 1024 * 1024
BITS_ALLOWED = (1, 2, 4)
LOSSLESS = ("PNG", "BMP")
COVER_FORMATS = ("PNG", "BMP", "JPEG")
ANALYSIS_SAMPLES = 3_000_000
MIN_WINDOW = 16384  # smaller samples are too noisy for the pairs test to mean anything
_SCRYPT_N = 2 ** 15


class StegoError(ValueError):
    """A problem the person can fix; the message is safe to show."""


def _pil():
    try:
        from PIL import Image
    except ImportError:  # pragma: no cover - pillow is a runtime requirement
        raise StegoError("Image support needs the Pillow package.") from None
    return Image


def open_image(data: bytes, formats: tuple[str, ...] = COVER_FORMATS):
    """Open and fully decode an image as RGB, refusing huge pictures before they are decoded."""
    Image = _pil()
    try:
        img = Image.open(io.BytesIO(data), formats=list(formats))
    except Exception:
        raise StegoError("Could not read that image. Use a PNG or BMP image." if formats == LOSSLESS
                         else "Could not read that image. Use a PNG, BMP or JPEG image.") from None
    fmt = img.format or ""
    width, height = img.size
    if width * height > MAX_PIXELS:
        raise StegoError(f"That image has {width * height:,} pixels. The limit is {MAX_PIXELS:,}.")
    try:
        img = img.convert("RGB")
    except Exception:
        raise StegoError("That image file is damaged and could not be decoded.") from None
    return img, fmt


def check_bits(bits: int) -> int:
    if bits not in BITS_ALLOWED:
        raise StegoError("Bits per colour channel must be 1, 2 or 4.")
    return bits


def capacity(width: int, height: int, bits: int, encrypted: bool = False) -> int:
    """Bytes of file data that fit (after the header, a name byte and, if used, the encryption overhead)."""
    raw = width * height * 3 * bits // 8
    return max(0, raw - HEADER_LEN - 1 - (ENCRYPTION_OVERHEAD if encrypted else 0))


# ----------------------------------------------------------------------------- bit packing
def _spread(data: bytes, bits: int) -> bytes:
    """One byte per colour sample: the next ``bits`` bits of the payload, most significant first."""
    per = 8 // bits
    mask = (1 << bits) - 1
    table = [bytes((b >> (8 - bits * (k + 1))) & mask for k in range(per)) for b in range(256)]
    return b"".join([table[b] for b in data])


def _gather(samples: bytes, bits: int) -> bytes:
    """The inverse of :func:`_spread`: collect the low ``bits`` of each sample into bytes."""
    per = 8 // bits
    count = len(samples) // per
    samples = samples[:count * per]
    if not samples:
        return b""
    text = bytearray(count * 8)
    for j in range(bits):
        shift = bits - 1 - j
        plane = samples.translate(bytes(48 + ((v >> shift) & 1) for v in range(256)))
        text[j::bits] = plane
    return int(text, 2).to_bytes(count, "big")


def _write_low_bits(flat: bytes, payload: bytes, bits: int) -> bytes:
    spread = _spread(payload, bits)
    n = len(spread)
    clear = int.from_bytes(bytes([0xFF ^ ((1 << bits) - 1)]) * n, "big")
    merged = (int.from_bytes(flat[:n], "big") & clear) | int.from_bytes(spread, "big")
    return merged.to_bytes(n, "big") + flat[n:]


def _read_bytes(flat: bytes, bits: int, nbytes: int) -> bytes:
    need = nbytes * 8 // bits
    return _gather(flat[:need], bits)


# ----------------------------------------------------------------------------- encryption
def _key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=8, p=1).derive(password.encode("utf-8"))


def _seal(container: bytes, password: str, header: bytes) -> bytes:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    return salt + nonce + AESGCM(_key(password, salt)).encrypt(nonce, container, header)


def _open(body: bytes, password: str, header: bytes) -> bytes:
    if len(body) < ENCRYPTION_OVERHEAD:
        raise StegoError("The hidden data is damaged.")
    salt, nonce, sealed = body[:SALT_LEN], body[SALT_LEN:SALT_LEN + NONCE_LEN], body[SALT_LEN + NONCE_LEN:]
    try:
        return AESGCM(_key(password, salt)).decrypt(nonce, sealed, header)
    except InvalidTag:
        raise StegoError("Wrong password, or the image was changed after the data was hidden.") from None


# ----------------------------------------------------------------------------- embed and extract
def embed(cover: bytes, data: bytes, filename: str = "", password: str = "", bits: int = 1) -> dict:
    check_bits(bits)
    if not data:
        raise StegoError("There is nothing to hide. Type a message or choose a file.")
    if len(data) > MAX_PAYLOAD:
        raise StegoError(f"The payload is {len(data):,} bytes. The limit is {MAX_PAYLOAD:,} bytes.")
    img, source_format = open_image(cover)
    name = filename.encode("utf-8")[:255]
    container = bytes([len(name)]) + name + data
    encrypted = bool(password)
    body_len = len(container) + (ENCRYPTION_OVERHEAD if encrypted else 0)
    room = capacity(img.width, img.height, bits, encrypted)
    if len(data) > room:
        raise StegoError(f"The payload is {len(data):,} bytes but this {img.width}x{img.height} image holds only "
                         f"{room:,} bytes at {bits} bit(s) per channel. Use a larger picture, more bits per "
                         "channel or a smaller payload.")
    header = MAGIC + bytes([FLAG_ENCRYPTED if encrypted else 0]) + struct.pack(">I", body_len)
    body = _seal(container, password, header) if encrypted else container
    flat = img.tobytes()
    blob = header + body
    stego_flat = _write_low_bits(flat, blob, bits)
    out = io.BytesIO()
    _pil().frombytes("RGB", img.size, stego_flat).save(out, "PNG")
    used = len(_spread(blob, bits))
    sample = min(used, 200_000)
    mse = sum((a - b) ** 2 for a, b in zip(flat[:sample], stego_flat[:sample])) / max(1, sample) * used / len(flat)
    return {
        "png": out.getvalue(), "encrypted": encrypted, "bits": bits, "width": img.width, "height": img.height,
        "payload_bytes": len(data), "capacity_bytes": room, "share_used": round(len(data) / room, 4) if room else 1.0,
        "psnr_db": None if mse == 0 else round(10 * math.log10(255 ** 2 / mse), 1), "source_format": source_format,
    }


def _find_header(flat: bytes, total_channels: int, bits: int | None):
    """Return (bits, flags, length) for the first low-bit setting that shows a valid header."""
    for b in ((bits,) if bits else BITS_ALLOWED):
        head = _read_bytes(flat, b, HEADER_LEN)
        if head[:4] != MAGIC:
            continue
        flags, length = head[4], struct.unpack(">I", head[5:9])[0]
        if flags & ~FLAG_ENCRYPTED or (HEADER_LEN + length) * 8 // b > total_channels:
            continue
        return b, flags, length
    return None


def extract(image: bytes, password: str = "", bits: int | None = None) -> dict:
    if bits is not None:
        check_bits(bits)
    img, _ = open_image(image, LOSSLESS)
    flat = img.tobytes()
    found = _find_header(flat, len(flat), bits)
    if not found:
        raise StegoError("No hidden data from this tool was found in that image. It must be the PNG or BMP "
                         "that the Hide tab produced, unchanged since then.")
    b, flags, length = found
    blob = _read_bytes(flat, b, HEADER_LEN + length)
    header, body = blob[:HEADER_LEN], blob[HEADER_LEN:]
    encrypted = bool(flags & FLAG_ENCRYPTED)
    if encrypted:
        if not password:
            raise StegoError("This image holds password-protected data. Enter the password.")
        container = _open(body, password, header)
    else:
        container = body
    if not container or len(container) < 1 + container[0]:
        raise StegoError("The hidden data is damaged.")
    name_len = container[0]
    return {"name": container[1:1 + name_len].decode("utf-8", "replace"), "data": container[1 + name_len:],
            "encrypted": encrypted, "bits": b}


# ----------------------------------------------------------------------------- steganalysis
def _gamma_q(a: float, x: float) -> float:
    """Regularised upper incomplete gamma function Q(a, x)."""
    if x <= 0:
        return 1.0
    ln_prefix = -x + a * math.log(x) - math.lgamma(a)
    if x < a + 1:
        term = total = 1.0 / a
        n = a
        for _ in range(1000):
            n += 1
            term *= x / n
            total += term
            if abs(term) < abs(total) * 1e-14:
                break
        return max(0.0, 1.0 - total * math.exp(ln_prefix))
    tiny = 1e-300
    b = x + 1 - a
    c, d = 1 / tiny, 1 / b
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = tiny if abs(d) < tiny else d
        c = b + an / c
        c = tiny if abs(c) < tiny else c
        d = 1 / d
        delta = d * c
        h *= delta
        if abs(delta - 1) < 1e-14:
            break
    return min(1.0, math.exp(ln_prefix) * h)


def chi_square_sf(chi: float, df: int) -> float:
    """P(X >= chi) for a chi-square variable with ``df`` degrees of freedom."""
    return 1.0 if df <= 0 else _gamma_q(df / 2, chi / 2)


def _pairs_statistic(counts: Counter) -> tuple[float, int]:
    """Westfeld-Pfitzmann statistic: LSB hiding makes the counts of values 2k and 2k+1 equal."""
    chi, df = 0.0, 0
    for k in range(128):
        a, b = counts.get(2 * k, 0), counts.get(2 * k + 1, 0)
        expected = (a + b) / 2
        if expected >= 5:
            chi += 2 * (a - expected) ** 2 / expected  # both bins of the pair, so one degree of freedom per pair
            df += 1
    return chi, max(0, df - 1)


def analyze(image: bytes) -> dict:
    img, fmt = open_image(image)
    flat = img.tobytes()
    channels = [flat[c::3][:ANALYSIS_SAMPLES] for c in range(3)]
    each = len(channels[0])
    sizes = sorted({s for s in (MIN_WINDOW, 65536, 262144, 1_048_576, each) if MIN_WINDOW <= s <= each})
    windows = []
    for size in sizes:
        chi_total, df_total = 0.0, 0
        for ch in channels:
            chi, df = _pairs_statistic(Counter(ch[:size]))
            chi_total += chi
            df_total += df
        windows.append({"samples_per_channel": size, "testable_pairs": df_total,
                        "p_value": round(chi_square_sf(chi_total, df_total), 4) if df_total >= 10 else None})
    testable = [w for w in windows if w["p_value"] is not None]
    peak = max(testable, key=lambda w: w["p_value"]) if testable else None
    lsb = bytes(v & 1 for v in range(256))
    ones = [round(ch.translate(lsb).count(1) / each, 4) if each else 0.0 for ch in channels]
    header = None
    for b in BITS_ALLOWED:
        head = _read_bytes(flat, b, HEADER_LEN)
        if head[:4] == MAGIC and not head[4] & ~FLAG_ENCRYPTED:
            length = struct.unpack(">I", head[5:9])[0]
            if (HEADER_LEN + length) * 8 // b <= len(flat):
                header = {"bits_per_channel": b, "password_protected": bool(head[4] & FLAG_ENCRYPTED),
                          "hidden_bytes": length}
                break
    if header:
        verdict, level = "A CyberShield hidden-data header is present in this image.", "found"
    elif peak is None:
        verdict, level = "Not enough variation in this image to run the statistical test.", "unknown"
    elif peak["p_value"] >= 0.05:
        verdict, level = "Sign of low-bit hiding: the colour values come in suspiciously equal pairs.", "likely"
    elif peak["p_value"] >= 0.01:
        verdict, level = "Weak sign of low-bit hiding. Treat as inconclusive.", "possible"
    else:
        verdict, level = "No statistical sign of low-bit hiding in the part of the image that was tested.", "none"
    notes = ["The p-value comes from a chi-square pairs test (Westfeld and Pfitzmann). An untouched photo scores "
             "close to 0 in every window; hidden data raises the windows it covers.",
             "This test targets sequential low-bit hiding and is not proof either way: hiding that is spread "
             "across the image, or a very small payload, can pass.",
             "Images made of few flat colours, or noise, can score high without any hidden data."]
    if fmt == "JPEG":
        notes.insert(0, "This is a JPEG. Compression rewrites the low bits, so this test says little about it.")
    Image = _pil()
    plane = img.crop((0, 0, min(img.width, 512), min(img.height, 512))).point(lambda v: 255 if v & 1 else 0)
    buf = io.BytesIO()
    Image.merge("RGB", plane.split()).save(buf, "PNG")
    return {"format": fmt, "width": img.width, "height": img.height, "verdict": verdict, "level": level,
            "header": header, "strongest_window": peak, "windows": windows, "share_of_low_bits_set": dict(zip("RGB", ones)),
            "notes": notes, "low_bit_plane_png": buf.getvalue()}


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
