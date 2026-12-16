"""Generates (compiles) challenges/rev1_xor_strings/strings_chal.

A tiny C program embeds the flag XOR'd with a single repeating byte key in its
.rodata section, and never prints it under any input - the program always just
prints "Access denied.". The flag is only recoverable through static analysis:
pull the bytes out with strings/objdump/xxd and brute-force the single-byte XOR
key (only 256 to try, and one of them produces a readable CTFSET{...} string).
"""
from __future__ import annotations

import subprocess
from pathlib import Path

FLAG = "CTFSET{reversing_is_just_patient_reading}"
KEY = 0x5A

HERE = Path(__file__).resolve().parent
CHAL_DIR = HERE.parent / "challenges" / "rev1_xor_strings"
SRC_DIR = HERE.parent / "solutions" / "src"
SRC_FILE = SRC_DIR / "rev1_strings_chal.c"
BIN_FILE = CHAL_DIR / "strings_chal"


def xor_bytes(data: bytes, key: int) -> bytes:
    return bytes(b ^ key for b in data)


def c_byte_array(data: bytes) -> str:
    return ", ".join(f"0x{b:02x}" for b in data)


def main() -> None:
    enc = xor_bytes(FLAG.encode(), KEY)
    assert xor_bytes(enc, KEY).decode() == FLAG

    source = f"""/* rev1 - "Strings and XOR" (medium)
 * This program never prints the flag under any input - it's hidden as XOR'd
 * bytes in .rodata. Pull the bytes out statically and brute-force the single
 * byte key (hint: it's one byte, so there are only 256 possibilities, and only
 * one of them produces a readable "CTFSET{{...}}" string).
 */
#include <stdio.h>

static const unsigned char secret[] = {{{c_byte_array(enc)}}};
static const unsigned int secret_len = {len(enc)};

int main(void) {{
    /* Referencing secret_len keeps the compiler from discarding `secret`. */
    if (secret_len == 0) {{
        return 1;
    }}
    printf("Access denied.\\n");
    return 0;
}}
"""
    SRC_DIR.mkdir(parents=True, exist_ok=True)
    SRC_FILE.write_text(source)

    CHAL_DIR.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["gcc", "-O0", "-fno-pie", "-no-pie", "-o", str(BIN_FILE), str(SRC_FILE)],
        check=True,
    )
    BIN_FILE.chmod(0o755)
    print(f"wrote {SRC_FILE} and compiled {BIN_FILE}")


if __name__ == "__main__":
    main()
