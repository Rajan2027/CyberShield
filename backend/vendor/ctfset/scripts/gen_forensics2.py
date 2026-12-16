"""Generates challenges/forensics2_stego/hidden.png.

LSB steganography: the flag's bytes (length-prefixed, 32-bit big-endian length
followed by the flag's own bytes) are hidden in the least-significant bit of the red
channel of consecutive pixels, left to right, top to bottom. The image itself is a
plain colour gradient - nothing looks unusual to the eye.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image

FLAG = "CTFSET{lsb_steganography_hides_in_plain_sight}"
WIDTH, HEIGHT = 64, 64

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "challenges" / "forensics2_stego" / "hidden.png"


def _bits_of(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def main() -> None:
    payload = len(FLAG).to_bytes(4, "big") + FLAG.encode()
    bits = list(_bits_of(payload))
    assert len(bits) <= WIDTH * HEIGHT, "image too small for payload"

    img = Image.new("RGB", (WIDTH, HEIGHT))
    pixels = img.load()
    bit_i = 0
    for y in range(HEIGHT):
        for x in range(WIDTH):
            # A smooth gradient so the carrier image looks like an ordinary test
            # pattern, not noise.
            r = (x * 255) // (WIDTH - 1)
            g = (y * 255) // (HEIGHT - 1)
            b = ((x + y) * 255) // (WIDTH + HEIGHT - 2)
            if bit_i < len(bits):
                r = (r & 0xFE) | bits[bit_i]
                bit_i += 1
            pixels[x, y] = (r, g, b)

    assert bit_i == len(bits)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    img.save(OUT)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
