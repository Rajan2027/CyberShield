"""Steganography Studio: round trips, password protection, limits and the statistical detector."""
import base64
import io
import random

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from backend import stego
from backend.main import app

client = TestClient(app)


def photo_like(width=320, height=240, seed=5, sigma=6.0) -> bytes:
    """A smooth gradient with sensor-like noise: the kind of picture where low-bit hiding is detectable."""
    rng = random.Random(seed)
    pixels = bytearray()
    for y in range(height):
        for x in range(width):
            base = x * 180 // width + y * 40 // height
            pixels += bytes(min(255, max(0, base + off + int(rng.gauss(0, sigma)))) for off in (20, 50, 80))
    out = io.BytesIO()
    Image.frombytes("RGB", (width, height), bytes(pixels)).save(out, "PNG")
    return out.getvalue()


@pytest.fixture(scope="module")
def cover() -> bytes:
    return photo_like()


@pytest.mark.parametrize("bits", [1, 2, 4])
def test_round_trip_for_every_bit_depth(cover, bits):
    secret = bytes(range(256)) * 5
    hidden = stego.embed(cover, secret, "keys.bin", "", bits)
    got = stego.extract(hidden["png"])
    assert got["data"] == secret and got["name"] == "keys.bin" and got["bits"] == bits and not got["encrypted"]


def test_hiding_changes_each_sample_by_at_most_the_chosen_bits(cover):
    hidden = stego.embed(cover, b"x" * 2000, "a.txt", "", 1)
    before = Image.open(io.BytesIO(cover)).convert("RGB").tobytes()
    after = Image.open(io.BytesIO(hidden["png"])).convert("RGB").tobytes()
    assert max(abs(a - b) for a, b in zip(before, after)) <= 1
    assert hidden["psnr_db"] is None or hidden["psnr_db"] > 50


def test_password_seals_the_data_and_wrong_password_is_refused(cover):
    hidden = stego.embed(cover, b"meet at noon", "note.txt", "correct horse", 1)
    assert hidden["encrypted"]
    assert stego.extract(hidden["png"], "correct horse")["data"] == b"meet at noon"
    with pytest.raises(stego.StegoError, match="Enter the password"):
        stego.extract(hidden["png"])
    with pytest.raises(stego.StegoError, match="Wrong password"):
        stego.extract(hidden["png"], "wrong")
    # The plaintext must not appear anywhere in the low bits.
    flat = Image.open(io.BytesIO(hidden["png"])).convert("RGB").tobytes()
    assert b"meet at noon" not in stego._gather(flat[:200_000], 1)


def test_tampering_with_the_image_is_detected(cover):
    hidden = stego.embed(cover, b"payload", "p.bin", "pw", 1)
    img = Image.open(io.BytesIO(hidden["png"])).convert("RGB")
    flat = bytearray(img.tobytes())
    flat[400] ^= 1  # flip one low bit inside the sealed body
    out = io.BytesIO()
    Image.frombytes("RGB", img.size, bytes(flat)).save(out, "PNG")
    with pytest.raises(stego.StegoError, match="Wrong password, or the image was changed"):
        stego.extract(out.getvalue(), "pw")


def test_capacity_limit_and_empty_payload_are_clear_errors(cover):
    room = stego.capacity(320, 240, 1)
    assert room == 320 * 240 * 3 // 8 - 10
    stego.embed(cover, b"a" * room, "", "", 1)
    with pytest.raises(stego.StegoError, match="holds only"):
        stego.embed(cover, b"a" * (room + 1), "", "", 1)
    with pytest.raises(stego.StegoError, match="nothing to hide"):
        stego.embed(cover, b"", "", "", 1)
    with pytest.raises(stego.StegoError, match="1, 2 or 4"):
        stego.embed(cover, b"x", "", "", 3)


def test_extract_from_an_untouched_image_and_from_jpeg(cover):
    with pytest.raises(stego.StegoError, match="No hidden data"):
        stego.extract(cover)
    jpeg = io.BytesIO()
    Image.open(io.BytesIO(cover)).save(jpeg, "JPEG")
    with pytest.raises(stego.StegoError, match="PNG or BMP"):
        stego.extract(jpeg.getvalue())
    with pytest.raises(stego.StegoError, match="Could not read"):
        stego.extract(b"not an image")


def test_a_jpeg_cover_is_accepted_and_the_result_is_a_png():
    jpeg = io.BytesIO()
    Image.open(io.BytesIO(photo_like(96, 96))).save(jpeg, "JPEG", quality=95)
    hidden = stego.embed(jpeg.getvalue(), b"from a jpeg", "j.txt", "", 1)
    assert hidden["source_format"] == "JPEG" and hidden["png"][:8] == b"\x89PNG\r\n\x1a\n"
    assert stego.extract(hidden["png"])["data"] == b"from a jpeg"


def test_oversized_pixel_count_is_refused_before_decoding(monkeypatch, cover):
    monkeypatch.setattr(stego, "MAX_PIXELS", 1000)
    with pytest.raises(stego.StegoError, match="pixels"):
        stego.embed(cover, b"x", "", "", 1)


def test_chi_square_survival_function_matches_known_values():
    assert stego.chi_square_sf(4.0, 2) == pytest.approx(0.1353352832, rel=1e-6)  # exp(-2)
    assert stego.chi_square_sf(3.841458820694124, 1) == pytest.approx(0.05, rel=1e-6)
    assert stego.chi_square_sf(0.0, 10) == 1.0
    assert stego.chi_square_sf(200.0, 127) < 1e-4


def test_detector_is_quiet_on_a_clean_image_and_flags_hidden_data(cover):
    clean = stego.analyze(cover)
    assert clean["level"] == "none" and clean["header"] is None
    rng = random.Random(1)
    full = stego.embed(cover, bytes(rng.getrandbits(8) for _ in range(stego.capacity(320, 240, 1) - 10)), "", "", 1)
    found = stego.analyze(full["png"])
    assert found["header"] == {"bits_per_channel": 1, "password_protected": False, "hidden_bytes": found["header"]["hidden_bytes"]}
    assert found["level"] == "found" and found["strongest_window"]["p_value"] >= 0.05
    assert found["low_bit_plane_png"][:4] == b"\x89PNG"


def test_detector_refuses_to_guess_on_a_flat_image():
    flat = io.BytesIO()
    Image.new("RGB", (64, 64), (10, 20, 30)).save(flat, "PNG")
    assert stego.analyze(flat.getvalue())["level"] == "unknown"


# ------------------------------------------------------------------ HTTP API
def _upload(cover, **fields):
    return {"file": ("cover.png", cover, "image/png")}, fields


def test_api_round_trip_with_a_text_message_and_a_file(cover):
    files, data = _upload(cover, message="hello from the api", password="pw", bits="2")
    r = client.post("/api/stego/embed", files=files, data=data)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["summary"]["encrypted"] and body["summary"]["bits"] == 2
    stego_png = base64.b64decode(body["base64"])
    out = client.post("/api/stego/extract", files={"file": ("s.png", stego_png, "image/png")}, data={"password": "pw"}).json()
    assert out["text"] == "hello from the api" and out["name"] == "message.txt" and out["password_protected"]
    assert base64.b64decode(out["base64"]) == b"hello from the api"

    blob = b"%PDF-1.4 binary \x00\x01"
    r = client.post("/api/stego/embed", files={"file": ("c.png", cover, "image/png"),
                                              "payload": ("..\\..\\evil/../report.pdf", blob, "application/pdf")})
    assert r.status_code == 200
    out = client.post("/api/stego/extract", files={"file": ("s.png", base64.b64decode(r.json()["base64"]), "image/png")}).json()
    assert out["name"] == "report.pdf" and out["text"] is None and out["bytes"] == len(blob)


def test_api_reports_problems_as_400_not_500(cover):
    assert client.post("/api/stego/embed", files={"file": ("c.png", cover, "image/png")}).status_code == 400
    r = client.post("/api/stego/embed", files={"file": ("c.png", cover, "image/png")}, data={"message": "x", "bits": "3"})
    assert r.status_code == 400 and "1, 2 or 4" in r.json()["detail"]
    assert client.post("/api/stego/extract", files={"file": ("c.png", cover, "image/png")}).status_code == 400
    assert client.post("/api/stego/analyze", files={"file": ("c.png", b"junk", "image/png")}).status_code == 400
    too_long = "p" * 1025
    assert client.post("/api/stego/embed", files={"file": ("c.png", cover, "image/png")},
                       data={"message": "x", "password": too_long}).status_code == 400


def test_api_capacity_and_analyze(cover):
    cap = client.post("/api/stego/capacity", files={"file": ("c.png", cover, "image/png")}).json()
    assert cap["width"] == 320 and cap["capacity_bytes"]["1"] == 320 * 240 * 3 // 8 - 10
    assert cap["capacity_bytes_with_password"]["1"] == cap["capacity_bytes"]["1"] - stego.ENCRYPTION_OVERHEAD
    report = client.post("/api/stego/analyze", files={"file": ("c.png", cover, "image/png")}).json()
    assert report["level"] == "none" and report["low_bit_plane"]["mime"] == "image/png"
    assert base64.b64decode(report["low_bit_plane"]["base64"])[:4] == b"\x89PNG"
    assert "low_bit_plane_png" not in report


def test_api_rejects_an_upload_over_the_size_limit():
    big = b"\x89PNG\r\n\x1a\n" + b"0" * (10 * 1024 * 1024 + 1)
    assert client.post("/api/stego/capacity", files={"file": ("big.png", big, "image/png")}).status_code == 413
