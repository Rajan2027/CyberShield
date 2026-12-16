"""Generates challenges/forensics1_metadata/photo.png.

A perfectly ordinary-looking PNG with the flag tucked into a tEXt metadata chunk - a
reminder that files carry more than the pixels you see, and that export tools
("Comment", "Author", GPS EXIF tags, etc.) often leave that metadata behind by default.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image
from PIL.PngImagePlugin import PngInfo

FLAG = "CTFSET{metadata_tells_more_than_pixels}"

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "challenges" / "forensics1_metadata" / "photo.png"


def main() -> None:
    img = Image.new("RGB", (320, 200), color=(70, 110, 160))
    # A couple of simple shapes so it at least looks like a "photo" someone exported,
    # not a blank test fixture.
    for x in range(40, 280):
        for y in range(40, 160):
            if (x - 160) ** 2 / 120**2 + (y - 100) ** 2 / 60**2 <= 1:
                img.putpixel((x, y), (235, 200, 120))

    info = PngInfo()
    info.add_text("Comment", f"internal QA render - do not publish - {FLAG}")
    info.add_text("Software", "AcmeExportTool 3.1")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    img.save(OUT, pnginfo=info)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
