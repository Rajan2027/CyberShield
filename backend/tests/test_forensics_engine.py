"""Ground-truth tests for the steganography analyzer engine.

Every sample is built here from known pieces, so each expected finding has a documented cause. Clean samples must
produce no findings at all: a detector that flags clean files is worse than none.
"""
import base64
import random
import struct
import time
import zlib

import pytest
from PIL import Image

from backend.stego_forensics import carving, entropy, formats, hexview
from backend.stego_forensics.analyze import analyze_bytes
from backend.tests import forensic_samples as S

HIDDEN = b"HIDDEN-DATA-" * 40


def run(data: bytes, name: str = "", seconds: float = 30.0) -> dict:
    return analyze_bytes(data, name, seconds)


def codes(result: dict) -> list[str]:
    return [f["code"] for f in result["findings"]]


def find(result: dict, code: str) -> dict:
    return next(f for f in result["findings"] if f["code"] == code)


# ---------------------------------------------------------------------------------------- clean files -----
@pytest.mark.parametrize("kind", sorted(S.ALL_CLEAN))
def test_clean_samples_produce_no_findings(kind):
    result = run(S.ALL_CLEAN[kind]())
    assert result["detected"]["type"] == kind
    assert result["findings"] == [], codes(result)
    assert result["embedded"] == []
    assert result["parse_failed"] is False
    assert result["risk"]["class"] == "informational"


def test_random_noise_images_never_produce_false_embedded_hits():
    for seed in range(25):
        random.seed(seed)
        img = Image.frombytes("RGB", (96, 96), random.randbytes(96 * 96 * 3))
        import io
        for fmt in ("PNG", "BMP", "TIFF"):
            buf = io.BytesIO()
            img.save(buf, fmt)
            result = run(buf.getvalue())
            assert result["embedded"] == [] and result["findings"] == [], (seed, fmt, codes(result))


def test_nothing_found_never_reads_as_clean():
    result = run(S.png())
    text = (result["risk"]["explanation"] + " " + result["risk"]["not_established"]).lower()
    assert "not the same as the file being clean" in text
    assert "safe" in text and "does not show that the file is safe" in text
    assert any("pixel or sample values" in w for w in result["warnings"])


def test_compressed_formats_are_not_flagged_for_high_entropy():
    for builder in (S.png, S.jpeg):
        result = run(builder())
        assert not any("entropy" in c for c in codes(result))
        assert all(r.get("entropy") is None or r["kind"] == "trailing" for r in result["regions"])


# ------------------------------------------------------------------------------------ appended data ------
@pytest.mark.parametrize("kind", ["png", "jpeg", "bmp", "tiff", "wav", "avi", "mp3", "pdf"])
def test_appended_data_is_found_at_the_exact_offset(kind):
    clean_len = len(S.ALL_CLEAN[kind]())
    result = run(S.ALL_CLEAN[kind](extra=HIDDEN) if kind != "pdf" else S.pdf(tail=HIDDEN))
    item = find(result, f"{kind}.trailing_data")
    assert item["offset"] == clean_len
    assert item["length"] == len(HIDDEN)
    assert item["category"] == "structural_anomaly" and item["severity"] == "medium" and item["confidence"] == "high"
    assert item["evidence"]["nature"] == "readable text"
    assert item["evidence"]["preview"].startswith("HIDDEN-DATA-")
    assert item["limitations"] and "not who put them there" in item["limitations"]
    assert result["risk"]["class"] == "medium"


def test_larger_appended_data_is_rated_higher():
    assert find(run(S.png(b"Q" * 4000)), "png.trailing_data")["severity"] == "high"


def test_mp4_appended_data_is_reported_at_the_exact_offset():
    clean_len = len(S.mp4())
    result = run(S.mp4(extra=HIDDEN))
    item = next(f for f in result["findings"] if f["code"] in ("mp4.trailing_data", "mp4.bad_box"))
    assert item["offset"] == clean_len


def test_flac_audio_frames_are_not_parsed_and_the_limit_is_stated():
    result = run(S.flac(extra=HIDDEN))
    assert result["detected"]["type"] == "flac"
    assert any("FLAC audio frames are not parsed" in w for w in result["warnings"])
    assert not any(c.endswith("trailing_data") for c in codes(result))


def test_small_trailing_data_has_lower_severity():
    result = run(S.png(b"\x00\x00\x00"))
    item = find(result, "png.trailing_data")
    assert item["severity"] == "low" and item["evidence"]["nature"] == "zero filled"


# -------------------------------------------------------------------------------------- embedded files ----
def test_zip_appended_to_an_image_is_found_validated_and_not_extracted():
    zipped = S.zip_bytes("secret.txt")
    clean_len = len(S.png())
    result = run(S.png(zipped))
    emb = result["embedded"]
    assert len(emb) == 1
    assert emb[0]["kind"] == "zip" and emb[0]["offset"] == clean_len and emb[0]["size"] == len(zipped)
    assert emb[0]["size_known"] is True and emb[0]["confidence"] == "high"
    assert emb[0]["location_kind"] == "trailing" and emb[0]["extraction_status"] == "not_extracted"
    assert emb[0]["sha256"] == __import__("hashlib").sha256(zipped).hexdigest()
    item = find(result, "embedded.zip")
    assert item["category"] == "confirmed_embedded" and item["severity"] == "medium"
    assert "does not show how it got there" in item["limitations"]
    assert "secret.txt" in item["explanation"]


def test_program_headers_are_rated_high_and_never_run():
    result = run(S.jpeg(S.fake_pe()))
    item = find(result, "embedded.exe")
    assert item["severity"] == "high" and item["offset"] == len(S.jpeg())
    assert "Nothing was extracted or opened" in item["limitations"]


def test_signature_without_valid_structure_is_not_reported():
    junk = b"PK\x03\x04" + b"\xff" * 40  # a ZIP signature followed by an impossible header
    fake_png = b"\x89PNG\r\n\x1a\n" + b"not a real png header at all"
    result = run(S.png(junk + fake_png + b"MZ" + b"\x00" * 100))
    assert result["embedded"] == []
    assert "embedded.zip" not in codes(result)


def test_zip_inside_a_private_png_chunk_is_found_in_its_place():
    zipped = S.zip_bytes()
    result = run(S.png_with_chunk(b"prVt", zipped + b"\x00" * 300))
    emb = result["embedded"]
    assert [e["kind"] for e in emb] == ["zip"]
    assert emb[0]["location_kind"] == "metadata" and emb[0]["location"] == "prVt"
    assert find(result, "embedded.zip")["severity"] == "medium"
    assert find(result, "png.unknown_chunk")["evidence"]["chunk"] == "prVt"


def test_a_jpeg_thumbnail_in_exif_is_not_treated_as_hidden():
    thumb_img = S.jpeg()
    tiff_part = b"II*\x00" + struct.pack("<I", 8) + struct.pack("<H", 0) + struct.pack("<I", 0)
    app1 = b"Exif\x00\x00" + tiff_part + thumb_img
    data = S.jpeg()
    data = data[:2] + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + data[2:]
    result = run(data)
    assert not any(f["code"] == "embedded.jpeg" for f in result["findings"])
    assert all(e["confidence"] == "low" for e in result["embedded"] if e["kind"] == "jpeg")


# ---------------------------------------------------------------------------------------- image rules ----
def test_png_bad_crc_is_reported():
    data = bytearray(S.png())
    data[29] ^= 0xFF  # inside the IHDR checksum
    result = run(bytes(data))
    assert find(result, "png.bad_crc")["severity"] == "medium"


def test_png_missing_iend_and_truncation():
    assert "png.no_iend" in codes(run(S.png()[:-12]))
    cut = run(S.png()[:60])
    assert "png.truncated_chunk" in codes(cut) and cut["parse_failed"] is True


def test_png_with_enormous_dimensions_is_flagged_not_decoded():
    ihdr = struct.pack(">IIBBBBB", 100000, 100000, 8, 2, 0, 0, 0)
    data = b"\x89PNG\r\n\x1a\n" + S.png_chunk(b"IHDR", ihdr) + S.png_chunk(b"IEND", b"")
    started = time.monotonic()
    result = run(data)
    assert time.monotonic() - started < 2
    assert "png.extreme_dimensions" in codes(result)


def test_compression_bomb_in_a_text_chunk_is_bounded():
    bomb = zlib.compress(b"\x00" * 60_000_000, 9)
    data = S.png_with_chunk(b"zTXt", b"Comment\x00\x00" + bomb)
    started = time.monotonic()
    result = run(data)
    assert time.monotonic() - started < 3
    assert result["completed"] is True


def test_large_encoded_text_chunk_is_noted():
    payload = base64.b64encode(random.Random(1).randbytes(3000))
    result = run(S.png_with_chunk(b"tEXt", b"Comment\x00" + payload))
    item = find(result, "png.large_text")
    assert item["evidence"]["looks_encoded"] is True and item["severity"] == "low"


def test_metadata_is_sanitized_and_never_interpreted():
    nasty = b"<script>alert(1)</script>\x00\x07\x1b[31m"
    result = run(S.png_with_chunk(b"tEXt", b"Ti\x01tle\x00" + nasty))
    for key, value in result["metadata"].items():
        assert all(ord(ch) >= 32 for ch in str(key) + str(value)), (key, value)
    assert any("<script>" in str(v) for v in result["metadata"].values())  # kept as plain text for display


def test_jpeg_comment_and_exif_fields_and_gps_note():
    make = b"TestCam\x00"
    ifd0 = struct.pack("<H", 2) + struct.pack("<HHII", 271, 2, 8, 38) + struct.pack("<HHII", 34853, 4, 1, 46) + struct.pack("<I", 0)
    tiff_block = b"II*\x00" + struct.pack("<I", 8) + ifd0 + make + struct.pack("<HI", 0, 0)
    app1 = b"Exif\x00\x00" + tiff_block
    com = b"C" * 1000
    data = S.jpeg()
    data = data[:2] + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xfe" + struct.pack(">H", len(com) + 2) + com + data[2:]
    result = run(data)
    assert result["metadata"]["exif:make"] == "TestCam"
    assert result["metadata"]["exif:gps_present"] is True
    assert find(result, "exif.gps")["severity"] == "info"
    assert find(result, "jpeg.large_comment")["severity"] == "low"


def test_bmp_reserved_bytes_and_size_mismatch():
    data = bytearray(S.bmp())
    data[6:10] = b"\x01\x02\x03\x04"
    result = run(bytes(data))
    assert find(result, "bmp.reserved_used")["offset"] == 6
    shorter = run(S.bmp()[:-40])
    assert "bmp.truncated" in codes(shorter)


# ----------------------------------------------------------------------------------- audio and video -----
def test_wav_junk_chunk_with_content_is_flagged_but_zeros_are_not():
    assert "wav.padding_content" in codes(run(S.wav_with_junk(b"SECRET-NOTE" * 5)))
    assert run(S.wav_with_junk(bytes(64)))["findings"] == []


def test_wav_header_fields():
    meta = run(S.wav())["metadata"]
    assert meta["channels"] == 1 and meta["sample_rate"] == 8000 and meta["bits_per_sample"] == 16


def test_avi_junk_with_content_and_header_fields():
    result = run(S.avi(junk=b"NOTE-NOTE-" * 8))
    assert "avi.padding_content" in codes(result)
    assert result["metadata"]["width"] == 64 and result["metadata"]["movi_chunks"] == 5


def test_mp3_walks_frames_and_accepts_normal_id3v1_tag():
    result = run(S.mp3(id3v1=True))
    assert result["findings"] == []
    assert result["metadata"]["frames"] == 12 and result["metadata"]["sample_rate"] == 44100
    assert result["metadata"]["id3:TIT2"] == "Hello"


def test_mp3_bytes_between_frames_and_extra_id3_content():
    result = run(S.mp3(gap=b"JUNK" * 150))
    item = find(result, "mp3.frame_gaps")
    assert item["evidence"]["gap_bytes"] == 600 and item["severity"] == "medium"
    padded = run(S.mp3(id3_padding=b"\x00" * 10 + b"LEFTOVER-BYTES" + b"\x00" * 20))
    assert "id3.padding_content" in codes(padded)


def test_mp3_large_private_frame_is_low_and_explained():
    result = run(S.mp3(geob=3000))
    item = find(result, "id3.large_geob")
    assert item["severity"] == "low" and "on purpose" in item["limitations"]


def test_flac_padding_with_content_is_flagged():
    assert "flac.padding_content" in codes(run(S.flac(padding=b"\x00" * 20 + b"HIDDEN-STUFF" + b"\x00" * 20)))
    assert run(S.flac())["metadata"]["sample_rate"] == 44100


def test_mp4_padding_box_with_content():
    assert "mp4.free_content" in codes(run(S.mp4(free=b"A-SECRET-INSIDE-A-FREE-BOX-" * 3)))
    meta = run(S.mp4())["metadata"]
    assert meta["brand"] == "isom" and meta["duration_seconds"] == 5.0


def test_truncated_mp4_box_is_reported():
    result = run(S.mp4()[:-100])
    assert any(c in codes(result) for c in ("mp4.bad_box",))


# ------------------------------------------------------------------------------------------------ pdf ----
def test_pdf_indicators_are_reported_with_honest_limits():
    result = run(S.pdf("/OpenAction << /S /JavaScript /JS (app.alert(1)) >> /Names << /EmbeddedFiles 9 0 R >>"))
    assert find(result, "pdf.javascript")["severity"] == "medium"
    assert find(result, "pdf.openaction")["severity"] == "low"
    assert find(result, "pdf.embeddedfiles")["severity"] == "medium"
    assert "not proof" in find(result, "pdf.javascript")["limitations"]
    assert result["metadata"]["info:Title"] == "Sample"


def test_pdf_launch_is_high_and_hex_escaped_names_are_noted():
    result = run(S.pdf("/AA << /S /Launch /F (cmd.exe) >> /J#61vaScript 1 0 R"))
    assert find(result, "pdf.launch")["severity"] == "high"
    assert "pdf.hex_names" in codes(result)


def test_pdf_object_streams_and_encryption_are_warned_about():
    result = run(S.pdf("/Type /ObjStm /Encrypt 5 0 R"))
    assert any("object streams" in w for w in result["warnings"])
    assert any("encrypted" in w for w in result["warnings"])


def test_pdf_data_after_eof_and_a_program_inside_it():
    result = run(S.pdf(tail=S.fake_pe()))
    assert "pdf.trailing_data" in codes(result) and "embedded.exe" in codes(result)


def test_pdf_whitespace_after_eof_is_not_trailing_data():
    assert run(S.pdf(tail=b"\r\n\r\n   \x00"))["findings"] == []


# ------------------------------------------------------------------------------------------- types ------
def test_extension_mismatch_is_reported_from_content_not_name():
    result = run(S.png(), "holiday.jpg")
    assert result["detected"]["type"] == "png"
    assert find(result, "file.extension_mismatch")["evidence"] == {}
    assert run(S.png(), "photo.PNG")["findings"] == []


@pytest.mark.parametrize("payload,label", [
    (S.zip_bytes(), "ZIP archive"), (S.fake_pe(), "Windows program"), (b"GIF89a" + bytes(20), "GIF image"),
    (b"\x7fELF\x02\x01\x01" + bytes(30), "Linux program"), (random.Random(3).randbytes(500), "Unrecognized file")])
def test_unsupported_types_are_refused_clearly(payload, label):
    result = run(payload)
    assert result["detected"]["supported"] is False and result["detected"]["label"] == label
    assert codes(result) == ["file.unsupported"] and result["risk"]["class"] == "inconclusive"


def test_detection_uses_magic_bytes():
    assert formats.detect(S.mp3())["type"] == "mp3"
    assert formats.detect(b"ID3\x03\x00\x00\x00\x00\x00\x00fLaC")["type"] == "flac"
    assert formats.detect(b"\xff\xfb\x90\x00" + bytes(50))["type"] == "mp3"
    assert formats.detect(b"junk" + b"%PDF-1.4\n")["type"] == "pdf"


# ------------------------------------------------------------------------------------------ robustness ---
@pytest.mark.parametrize("kind", sorted(S.ALL_CLEAN))
def test_truncation_and_corruption_never_crash(kind):
    base = S.ALL_CLEAN[kind]()
    rng = random.Random(f"fuzz-{kind}")
    cases = [base[:n] for n in (1, 4, 8, 12, 20, 33, 64, len(base) // 3, len(base) // 2, len(base) - 1) if 0 < n < len(base)]
    for _ in range(40):
        mutated = bytearray(base)
        for _ in range(rng.randint(1, 12)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        cases.append(bytes(mutated))
    for case in cases:
        result = run(case, f"x.{kind}")
        assert isinstance(result["risk"]["class"], str) and "findings" in result


def test_hostile_headers_do_not_cause_huge_loops_or_memory():
    started = time.monotonic()
    chunks = struct.pack(">I", 0) + b"tEXt" + struct.pack(">I", zlib.crc32(b"tEXt")) 
    many = b"\x89PNG\r\n\x1a\n" + chunks * 30000
    assert run(many)["findings"] is not None
    assert run(b"RIFF" + struct.pack("<I", 0xFFFFFFF0) + b"WAVE" + b"\x00" * 64)["findings"] is not None
    assert run(b"\x00\x00\x00\x08ftyp" + (b"\x00\x00\x00\x08free" * 30000))["findings"] is not None
    assert time.monotonic() - started < 10


def test_time_limit_returns_a_partial_result_instead_of_hanging():
    result = run(S.png(b"x" * 200_000), seconds=0)
    assert result["completed"] is False and result["timed_out"] is True
    assert any("time limit" in w for w in result["warnings"])
    assert result["risk"]["class"] in ("inconclusive", "informational", "low", "medium", "high")


# ---------------------------------------------------------------------------------- helper modules ------
def test_entropy_classification_describes_without_judging():
    assert entropy.classify(bytes(500))["nature"] == "zero filled"
    assert entropy.classify(b"Hello world, this is plain readable text. " * 20)["nature"] == "readable text"
    assert entropy.classify(random.Random(2).randbytes(5000))["nature"] == "random-looking or compressed"
    assert entropy.shannon(bytes(range(256)) * 4) == 8.0
    assert len(entropy.profile(random.Random(2).randbytes(2_000_000))) <= 256


def test_hex_dump_is_bounded_and_labelled():
    data = bytes(range(256)) * 40
    regions = [{"start": 0, "end": 100, "length": 100, "kind": "chunk", "label": "First"}]
    page = hexview.dump(data, 0, 999_999, regions)
    assert page["length"] == hexview.MAX_READ and len(page["rows"]) == 256
    assert page["rows"][0]["region"] == "First" and page["rows"][0]["ascii"].startswith("...")
    assert hexview.dump(data, len(data) + 50, 10, regions)["rows"] == []


def test_search_validates_input_and_limits_hits():
    data = b"AB" * 1000 + b"ZIPDATA"
    out = hexview.search(data, "AB", "text")
    assert len(out["hits"]) == hexview.MAX_HITS and out["more"] is True
    assert hexview.search(data, "5a 49 50", "hex")["hits"] == [2000]
    for bad, mode in (("zz", "hex"), ("abc", "hex"), ("", "text"), ("x" * 300, "text")):
        with pytest.raises(ValueError):
            hexview.search(data, bad, mode)


def test_carving_is_deterministic_and_capped():
    data = S.png(S.zip_bytes() * 80)
    first, second = run(data), run(data)
    assert [e["offset"] for e in first["embedded"]] == [e["offset"] for e in second["embedded"]]
    assert len(first["embedded"]) <= carving.MAX_HITS_PER_KIND + 1
