"""Generates challenges/crypto1_layers/layers.txt.

The flag is wrapped in three layers of plain *encoding* (not encryption) chained
together, to make the point that base64/rot13/hex are not secrets - they're just
alphabets. Peeling them off, in reverse order, recovers the flag.

Layering order applied to the flag: base64 -> rot13 (letters only) -> hex.
So to solve: hex-decode, then rot13 (rot13 is its own inverse), then base64-decode.
"""
from __future__ import annotations

import base64
import codecs
from pathlib import Path

FLAG = "CTFSET{layers_of_encoding_arent_encryption}"

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "challenges" / "crypto1_layers" / "layers.txt"


def encode(flag: str) -> str:
    step1 = base64.b64encode(flag.encode()).decode()
    step2 = codecs.encode(step1, "rot13")
    step3 = step2.encode().hex()
    return step3


def decode(blob: str) -> str:
    step2 = bytes.fromhex(blob).decode()
    step1 = codecs.decode(step2, "rot13")
    flag = base64.b64decode(step1).decode()
    return flag


def main() -> None:
    blob = encode(FLAG)
    assert decode(blob) == FLAG, "encode/decode round trip failed"
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        "This file has been encoded three times. Peel the layers off to find the flag.\n"
        "Hint: look at what kind of characters appear here - that tells you the outermost "
        "layer.\n\n"
        f"{blob}\n"
    )
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
