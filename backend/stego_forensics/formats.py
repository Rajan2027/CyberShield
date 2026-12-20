"""Recognize a file by its first bytes, never by its name or the type the browser reports."""
from __future__ import annotations

SUPPORTED = {
    "png": ("image/png", "PNG image", ("png",)),
    "jpeg": ("image/jpeg", "JPEG image", ("jpg", "jpeg", "jpe", "jfif")),
    "bmp": ("image/bmp", "BMP image", ("bmp", "dib")),
    "tiff": ("image/tiff", "TIFF image", ("tif", "tiff")),
    "wav": ("audio/wav", "WAV audio", ("wav", "wave")),
    "mp3": ("audio/mpeg", "MP3 audio", ("mp3",)),
    "flac": ("audio/flac", "FLAC audio", ("flac",)),
    "mp4": ("video/mp4", "MP4 video", ("mp4", "m4v", "m4a", "mov")),
    "avi": ("video/x-msvideo", "AVI video", ("avi",)),
    "pdf": ("application/pdf", "PDF document", ("pdf",)),
}

RECOGNIZED_UNSUPPORTED = {
    "zip": "ZIP archive", "exe": "Windows program", "elf": "Linux program", "gif": "GIF image",
    "7z": "7-Zip archive", "rar": "RAR archive", "gzip": "gzip archive",
}


def _mp3_after_id3(data: bytes) -> bool:
    if data[:3] != b"ID3" or len(data) < 10:
        return False
    size = ((data[6] & 0x7F) << 21) | ((data[7] & 0x7F) << 14) | ((data[8] & 0x7F) << 7) | (data[9] & 0x7F)
    after = 10 + size
    return data[after:after + 4] != b"fLaC"


def detect(data: bytes, filename: str = "") -> dict:
    head = data[:16]
    kind = None
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        kind = "png"
    elif head.startswith(b"\xff\xd8\xff"):
        kind = "jpeg"
    elif head.startswith(b"BM") and len(data) >= 26:
        kind = "bmp"
    elif head[:4] in (b"II*\x00", b"MM\x00*"):
        kind = "tiff"
    elif head[:4] == b"RIFF" and data[8:12] == b"WAVE":
        kind = "wav"
    elif head[:4] == b"RIFF" and data[8:12] == b"AVI ":
        kind = "avi"
    elif head.startswith(b"fLaC"):
        kind = "flac"
    elif head.startswith(b"ID3"):
        kind = "mp3" if _mp3_after_id3(data) else "flac"
    elif len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0 and (head[1] & 0x06) != 0x00:
        kind = "mp3"
    elif data[4:8] == b"ftyp":
        kind = "mp4"
    elif head.startswith(b"%PDF-"):
        kind = "pdf"
    elif data[:1024].find(b"%PDF-") > 0:
        kind = "pdf"
    other = None
    if kind is None:
        if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            other = "zip"
        elif head.startswith(b"MZ"):
            other = "exe"
        elif head.startswith(b"\x7fELF"):
            other = "elf"
        elif head.startswith((b"GIF87a", b"GIF89a")):
            other = "gif"
        elif head.startswith(b"7z\xbc\xaf\x27\x1c"):
            other = "7z"
        elif head.startswith(b"Rar!\x1a\x07"):
            other = "rar"
        elif head.startswith(b"\x1f\x8b"):
            other = "gzip"
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if kind:
        mime, label, extensions = SUPPORTED[kind]
        mismatch = bool(ext) and ext not in extensions
        return {"type": kind, "label": label, "mime": mime, "supported": True, "extension": ext,
                "extension_matches": not mismatch, "expected_extensions": list(extensions)}
    return {"type": other or "unknown", "label": RECOGNIZED_UNSUPPORTED.get(other or "", "Unrecognized file"),
            "mime": "application/octet-stream", "supported": False, "extension": ext, "extension_matches": True,
            "expected_extensions": []}
