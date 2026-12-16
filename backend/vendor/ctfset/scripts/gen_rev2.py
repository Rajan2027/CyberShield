"""Generates (compiles) challenges/rev2_crackme/crackme.

A password-gated crackme (hard). The check is NOT a plain strcmp (that would show up
directly in `strings`) - each input character is transformed with
`(input[i] + i*7) % 128` and compared against an embedded `expected[]` array. The
transform is linear and fully invertible once you've read it out of the disassembly:
    input[i] = (expected[i] - 7*i) mod 128
Enter the right password and the program XOR-decrypts the embedded flag bytes and
prints it - the flag itself is never present in the binary as plaintext.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

PASSWORD = "unlockme1337"
FLAG = "CTFSET{patience_plus_disassembly_wins}"
FLAG_KEY = 0x5A

HERE = Path(__file__).resolve().parent
CHAL_DIR = HERE.parent / "challenges" / "rev2_crackme"
SRC_DIR = HERE.parent / "solutions" / "src"
SRC_FILE = SRC_DIR / "rev2_crackme.c"
BIN_FILE = CHAL_DIR / "crackme"


def c_byte_array(values) -> str:
    return ", ".join(f"0x{v:02x}" for v in values)


def main() -> None:
    expected = [(ord(ch) + i * 7) % 128 for i, ch in enumerate(PASSWORD)]
    # Confirm the transform really is invertible the way the writeup claims.
    recovered = "".join(chr((e - i * 7) % 128) for i, e in enumerate(expected))
    assert recovered == PASSWORD

    flag_enc = [b ^ FLAG_KEY for b in FLAG.encode()]
    flag_dec = bytes(b ^ FLAG_KEY for b in flag_enc).decode()
    assert flag_dec == FLAG

    source = f"""/* rev2 - "Crackme" (hard)
 * Enter the right password to unlock the flag. The check is not a plain string
 * compare - each character of your input is transformed and compared against
 * `expected[]`. Read the transform out of the disassembly; it's linear and
 * invertible, no brute force needed.
 */
#include <stdio.h>
#include <string.h>

static const unsigned char expected[] = {{{c_byte_array(expected)}}};
static const unsigned int expected_len = {len(expected)};

static const unsigned char flag_enc[] = {{{c_byte_array(flag_enc)}}};
static const unsigned int flag_len = {len(flag_enc)};
static const unsigned char flag_key = 0x{FLAG_KEY:02x};

int main(void) {{
    char buf[64];
    if (!fgets(buf, sizeof(buf), stdin)) {{
        return 1;
    }}
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\\n' || buf[len - 1] == '\\r')) {{
        buf[--len] = 0;
    }}
    if (len != expected_len) {{
        printf("Nope.\\n");
        return 1;
    }}
    for (unsigned int i = 0; i < expected_len; i++) {{
        unsigned char transformed = (unsigned char)(((int)(unsigned char)buf[i] + (int)i * 7) % 128);
        if (transformed != expected[i]) {{
            printf("Nope.\\n");
            return 1;
        }}
    }}
    printf("Flag: ");
    for (unsigned int i = 0; i < flag_len; i++) {{
        putchar(flag_enc[i] ^ flag_key);
    }}
    printf("\\n");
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
