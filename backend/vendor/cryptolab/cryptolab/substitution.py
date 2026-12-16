"""Classical substitution ciphers: monoalphabetic, polyalphabetic and polygraphic.

Conventions (shared by every function here):
  * Keys have NO length limit. Text keys may be any length, numeric keys are processed digit by digit
    (never converted to a fixed-width integer), and Hill matrices may be any size n x n.
  * Alphabetic-stream ciphers (Caesar, Vigenere, ...) keep case and pass non-letters through unchanged.
  * Digraph/block ciphers (Playfair, Hill, Bifid, ...) work on letters only: output is upper-case without
    spaces or punctuation, and padding letters (X) added on encryption stay in the decrypted text.
These are teaching ciphers. None of them is secure.
"""
from __future__ import annotations

import hashlib
import math
import random
import secrets
from collections.abc import Callable

UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
UP_NO_J = "ABCDEFGHIKLMNOPQRSTUVWXYZ"


class CipherError(ValueError):
    """Raised for invalid keys or input; the message is safe to show to the user."""


# ------------------------------------------------------------------ helpers
def letters_only(text: str, merge_j: bool = False) -> str:
    out = "".join(c for c in text.upper() if "A" <= c <= "Z")
    return out.replace("J", "I") if merge_j else out


def int_mod(value: str | int, modulus: int) -> int:
    """value mod modulus for a decimal string of ANY length (no fixed-width integer, no digit limit)."""
    if isinstance(value, int):
        return value % modulus
    text = str(value).strip().replace("_", "").replace(" ", "")
    negative = text.startswith("-")
    text = text.lstrip("+-")
    if not text or not text.isdigit():
        raise CipherError("The key must be a whole number")
    result = 0
    for i in range(0, len(text), 18):
        chunk = text[i:i + 18]
        result = (result * 10 ** len(chunk) + int(chunk)) % modulus
    return (-result) % modulus if negative else result


def keyed_alphabet(keyword: str, alphabet: str = UP) -> str:
    seen: dict[str, None] = {}
    for c in keyword.upper():
        if c in alphabet:
            seen.setdefault(c)
    for c in alphabet:
        seen.setdefault(c)
    return "".join(seen)


def _stream(text: str, fn: Callable[[int, int], int]) -> str:
    """Apply fn(letter_index, value 0-25) -> value to letters only, preserving case and other characters."""
    out: list[str] = []
    n = 0
    for c in text:
        if "A" <= c <= "Z":
            out.append(UP[fn(n, ord(c) - 65) % 26]); n += 1
        elif "a" <= c <= "z":
            out.append(UP[fn(n, ord(c) - 97) % 26].lower()); n += 1
        else:
            out.append(c)
    return "".join(out)


def _need_letters(key: str, name: str = "key") -> list[int]:
    values = [ord(c) - 65 for c in key.upper() if "A" <= c <= "Z"]
    if not values:
        raise CipherError(f"The {name} must contain at least one letter")
    return values


def _direction(op: str) -> int:
    if op not in ("encrypt", "decrypt"):
        raise CipherError("operation must be encrypt or decrypt")
    return 1 if op == "encrypt" else -1


# ------------------------------------------------- A. monoalphabetic ciphers
def additive(text: str, shift: str | int, op: str) -> str:
    k = int_mod(shift, 26) * _direction(op)
    return _stream(text, lambda i, v: v + k)


def multiplicative(text: str, a: str | int, op: str) -> str:
    a26 = int_mod(a, 26)
    if math.gcd(a26, 26) != 1:
        raise CipherError("The multiplier must be coprime with 26 (not even and not a multiple of 13)")
    k = a26 if op == "encrypt" else pow(a26, -1, 26)
    _direction(op)
    return _stream(text, lambda i, v: v * k)


def affine(text: str, a: str | int, b: str | int, op: str) -> str:
    a26, b26 = int_mod(a, 26), int_mod(b, 26)
    if math.gcd(a26, 26) != 1:
        raise CipherError("The multiplier a must be coprime with 26")
    _direction(op)
    if op == "encrypt":
        return _stream(text, lambda i, v: a26 * v + b26)
    inv = pow(a26, -1, 26)
    return _stream(text, lambda i, v: inv * (v - b26))


def _mapping_cipher(text: str, table: str, op: str) -> str:
    _direction(op)
    forward = {UP[i]: table[i] for i in range(26)}
    mapping = forward if op == "encrypt" else {v: k for k, v in forward.items()}
    return "".join(
        mapping[c] if c in mapping else mapping[c.upper()].lower() if c.upper() in mapping and c.islower() else c
        for c in text
    )


def monoalphabetic(text: str, cipher_alphabet: str, op: str) -> str:
    table = cipher_alphabet.upper().replace(" ", "")
    if len(table) != 26 or set(table) != set(UP):
        raise CipherError("The key must be a permutation of the 26 letters A-Z, each used exactly once")
    return _mapping_cipher(text, table, op)


def keyword_cipher(text: str, keyword: str, op: str) -> str:
    if not any("A" <= c <= "Z" for c in keyword.upper()):
        raise CipherError("The keyword must contain at least one letter")
    return _mapping_cipher(text, keyed_alphabet(keyword), op)


def random_permutation_key(seed: str = "") -> str:
    letters = list(UP)
    if seed:
        random.Random(hashlib.sha256(seed.encode()).digest()).shuffle(letters)  # nosec B311
    else:
        secrets.SystemRandom().shuffle(letters)
    return "".join(letters)


# Approximate English letter frequency per 100 homophone slots.
_HOMOPHONE_WEIGHTS = dict(zip(
    "ETAOINSHRDLCUMWFGYPBVKJXQZ",
    [11, 8, 8, 8, 7, 7, 6, 6, 6, 4, 4, 3, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1], strict=True))


def homophonic_table(key: str) -> dict[str, list[str]]:
    numbers = [f"{n:02d}" for n in range(100)]
    random.Random(hashlib.sha256(("homophonic:" + key).encode()).digest()).shuffle(numbers)  # nosec B311
    table: dict[str, list[str]] = {}
    pos = 0
    for letter in "ETAOINSHRDLCUMWFGYPBVKJXQZ":
        count = _HOMOPHONE_WEIGHTS[letter]
        table[letter] = numbers[pos:pos + count]
        pos += count
    return table


def homophonic(text: str, key: str, op: str, deterministic: bool = False) -> str:
    table = homophonic_table(key)
    if op == "encrypt":
        out = []
        for i, c in enumerate(letters_only(text)):
            options = table[c]
            out.append(options[i % len(options)] if deterministic else secrets.choice(options))
        return " ".join(out)
    if op != "decrypt":
        raise CipherError("operation must be encrypt or decrypt")
    reverse = {n: letter for letter, numbers in table.items() for n in numbers}
    tokens = text.replace(",", " ").split()
    if len(tokens) == 1 and len(tokens[0]) > 2 and tokens[0].isdigit() and len(tokens[0]) % 2 == 0:
        tokens = [tokens[0][i:i + 2] for i in range(0, len(tokens[0]), 2)]
    try:
        return "".join(reverse[t] for t in tokens)
    except KeyError as exc:
        raise CipherError(f"{exc.args[0]!r} is not a two-digit homophone (00-99)") from None


# -------------------------------------------------- B. polyalphabetic ciphers
def vigenere(text: str, key: str, op: str) -> str:
    ks = _need_letters(key)
    d = _direction(op)
    return _stream(text, lambda i, v: v + d * ks[i % len(ks)])


def autokey(text: str, key: str, op: str) -> str:
    ks = _need_letters(key)
    d = _direction(op)
    plain: list[int] = []
    out = []
    n = 0
    for c in text:
        if c.isalpha() and c.isascii():
            v = ord(c.upper()) - 65
            k = ks[n] if n < len(ks) else plain[n - len(ks)]
            r = (v + d * k) % 26
            plain.append(v if d == 1 else r)
            out.append(UP[r] if c.isupper() else UP[r].lower()); n += 1
        else:
            out.append(c)
    return "".join(out)


def beaufort(text: str, key: str, op: str = "encrypt") -> str:
    """Beaufort is reciprocal: encrypting and decrypting are the same operation."""
    _direction(op)
    ks = _need_letters(key)
    return _stream(text, lambda i, v: ks[i % len(ks)] - v)


def running_key(text: str, key: str, op: str) -> str:
    ks = _need_letters(key)
    count = sum(1 for c in text if c.isascii() and c.isalpha())
    if len(ks) < count:
        raise CipherError(f"A running key must be at least as long as the message ({count} letters); yours has {len(ks)}")
    d = _direction(op)
    return _stream(text, lambda i, v: v + d * ks[i])


def one_time_pad(text: str, pad: str, op: str) -> tuple[str, str]:
    """Letter OTP (mod 26). A blank pad generates a fresh random one. Returns (result, pad used)."""
    count = sum(1 for c in text if c.isascii() and c.isalpha())
    if not pad.strip():
        if op != "encrypt":
            raise CipherError("Decryption needs the pad that was used to encrypt")
        pad = "".join(secrets.choice(UP) for _ in range(count))
    ks = _need_letters(pad, "pad")
    if len(ks) < count:
        raise CipherError(f"The pad must be at least as long as the message ({count} letters); yours has {len(ks)}")
    d = _direction(op)
    return _stream(text, lambda i, v: v + d * ks[i]), pad


def gronsfeld(text: str, digits: str, op: str) -> str:
    ks = [int(c) for c in digits if c.isdigit()]
    if not ks:
        raise CipherError("The Gronsfeld key must contain digits")
    d = _direction(op)
    return _stream(text, lambda i, v: v + d * ks[i % len(ks)])


def trithemius(text: str, op: str, start: str | int = 0) -> str:
    s = int_mod(start, 26)
    d = _direction(op)
    return _stream(text, lambda i, v: v + d * (i + s))


def porta(text: str, key: str, op: str = "encrypt") -> str:
    """Porta is reciprocal (13 alphabets, one per pair of key letters)."""
    ks = _need_letters(key)
    _direction(op)

    def f(i: int, v: int) -> int:
        s = ks[i % len(ks)] // 2
        return 13 + (v + s) % 13 if v < 13 else (v - 13 - s) % 13
    return _stream(text, f)


def alberti(text: str, key: str, op: str, mixed_keyword: str = "", interval: int = 5) -> str:
    """Alberti disc: a fixed outer ring (A-Z) and a mixed inner ring turned to a new index letter
    (taken from the key, in turn) after every `interval` letters."""
    ks = _need_letters(key)
    if interval < 1:
        raise CipherError("interval must be at least 1")
    inner = keyed_alphabet(mixed_keyword)
    d = _direction(op)
    out = []
    n = 0
    for c in text:
        if c.isascii() and c.isalpha():
            offset = ks[(n // interval) % len(ks)]
            v = ord(c.upper()) - 65
            r = inner[(v + offset) % 26] if d == 1 else UP[(inner.index(c.upper()) - offset) % 26]
            out.append(r if c.isupper() else r.lower()); n += 1
        else:
            out.append(c)
    return "".join(out)


# ------------------------------------------------- C. polygraphic ciphers
def square(keyword: str, alphabet: str = UP_NO_J) -> str:
    return keyed_alphabet(keyword.upper().replace("J", "I") if "J" not in alphabet else keyword, alphabet)


def _pos(sq: str, ch: str, width: int) -> tuple[int, int]:
    i = sq.index(ch)
    return divmod(i, width)


def playfair(text: str, key: str, op: str) -> str:
    sq = square(key)
    _direction(op)
    data = letters_only(text, merge_j=True)
    if op == "encrypt":
        pairs: list[str] = []
        i = 0
        while i < len(data):
            a = data[i]
            b = data[i + 1] if i + 1 < len(data) else "X"
            if a == b:
                b = "X" if a != "X" else "Q"
                i += 1
            else:
                i += 2
            pairs.append(a + b)
    else:
        if len(data) % 2:
            raise CipherError("Playfair ciphertext must have an even number of letters")
        pairs = [data[i:i + 2] for i in range(0, len(data), 2)]
    step = 1 if op == "encrypt" else -1
    out = []
    for a, b in pairs:
        (r1, c1), (r2, c2) = _pos(sq, a, 5), _pos(sq, b, 5)
        if r1 == r2:
            out.append(sq[r1 * 5 + (c1 + step) % 5] + sq[r2 * 5 + (c2 + step) % 5])
        elif c1 == c2:
            out.append(sq[((r1 + step) % 5) * 5 + c1] + sq[((r2 + step) % 5) * 5 + c2])
        else:
            out.append(sq[r1 * 5 + c2] + sq[r2 * 5 + c1])
    return "".join(out)


def _matrix_from_key(key: str) -> list[list[int]]:
    tokens = key.replace(",", " ").replace(";", " ").split()
    if len(tokens) > 1 and all(t.lstrip("-").isdigit() for t in tokens):
        values = [int_mod(t, 26) for t in tokens]
    else:
        values = [ord(c) - 65 for c in key.upper() if "A" <= c <= "Z"]
    n = math.isqrt(len(values))
    if n < 1 or n * n != len(values):
        raise CipherError(f"The Hill key needs n x n values (4, 9, 16, 25 ...); you gave {len(values)}")
    return [values[r * n:(r + 1) * n] for r in range(n)]


def _inverse_mod_prime(m: list[list[int]], p: int) -> list[list[int]] | None:
    n = len(m)
    a = [[v % p for v in row] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(m)]
    for col in range(n):
        pivot = next((r for r in range(col, n) if a[r][col] % p), None)
        if pivot is None:
            return None
        a[col], a[pivot] = a[pivot], a[col]
        inv = pow(a[col][col], -1, p)
        a[col] = [(v * inv) % p for v in a[col]]
        for r in range(n):
            if r != col and a[r][col]:
                f = a[r][col]
                a[r] = [(x - f * y) % p for x, y in zip(a[r], a[col], strict=True)]
    return [row[n:] for row in a]


def hill_inverse(m: list[list[int]]) -> list[list[int]]:
    """Inverse mod 26 via the inverses mod 2 and mod 13 combined with the CRT (works for any size n)."""
    i2, i13 = _inverse_mod_prime(m, 2), _inverse_mod_prime(m, 13)
    if i2 is None or i13 is None:
        raise CipherError("This key matrix cannot be inverted mod 26 (its determinant shares a factor with 26)")
    n = len(m)
    return [[(13 * i2[r][c] + 14 * i13[r][c]) % 26 for c in range(n)] for r in range(n)]


def hill(text: str, key: str, op: str) -> str:
    m = _matrix_from_key(key)
    n = len(m)
    _direction(op)
    if op == "decrypt":
        m = hill_inverse(m)
    else:
        hill_inverse(m)  # fail early when the key could never be decrypted
    data = [ord(c) - 65 for c in letters_only(text)]
    while len(data) % n:
        data.append(23)  # X
    out = []
    for i in range(0, len(data), n):
        block = data[i:i + n]
        out.extend(sum(m[r][c] * block[c] for c in range(n)) % 26 for r in range(n))
    return "".join(UP[v] for v in out)


def four_square(text: str, key1: str, key2: str, op: str) -> str:
    plain, tr, bl = UP_NO_J, square(key1), square(key2)
    data = letters_only(text, merge_j=True)
    if len(data) % 2:
        if op == "decrypt":
            raise CipherError("Ciphertext must have an even number of letters")
        data += "X"
    _direction(op)
    out = []
    for i in range(0, len(data), 2):
        a, b = data[i], data[i + 1]
        if op == "encrypt":
            (r1, c1), (r2, c2) = _pos(plain, a, 5), _pos(plain, b, 5)
            out.append(tr[r1 * 5 + c2] + bl[r2 * 5 + c1])
        else:
            (r1, x), (r2, y) = _pos(tr, a, 5), _pos(bl, b, 5)
            out.append(plain[r1 * 5 + y] + plain[r2 * 5 + x])
    return "".join(out)


def two_square(text: str, key1: str, key2: str, op: str) -> str:
    left, right = square(key1), square(key2)
    data = letters_only(text, merge_j=True)
    if len(data) % 2:
        if op == "decrypt":
            raise CipherError("Ciphertext must have an even number of letters")
        data += "X"
    _direction(op)
    out = []
    for i in range(0, len(data), 2):
        a, b = data[i], data[i + 1]
        if op == "encrypt":
            (r1, c1), (r2, c2) = _pos(left, a, 5), _pos(right, b, 5)
            out.append(right[r1 * 5 + c2] + left[r2 * 5 + c1])
        else:
            (r1, c2), (r2, c1) = _pos(right, a, 5), _pos(left, b, 5)
            out.append(left[r1 * 5 + c1] + right[r2 * 5 + c2])
    return "".join(out)


def bifid(text: str, key: str, op: str, period: int = 0) -> str:
    sq = square(key)
    data = letters_only(text, merge_j=True)
    _direction(op)
    block = period if period > 0 else max(len(data), 1)
    out = []
    for i in range(0, len(data), block):
        chunk = data[i:i + block]
        if op == "encrypt":
            coords = [_pos(sq, c, 5) for c in chunk]
            seq = [r for r, _ in coords] + [c for _, c in coords]
            out.extend(sq[seq[j] * 5 + seq[j + 1]] for j in range(0, len(seq), 2))
        else:
            # undo: the flat sequence is rows then cols; ciphertext letters supply it two at a time
            flat = []
            for c in chunk:
                flat.extend(_pos(sq, c, 5))
            rows, cols = flat[:len(chunk)], flat[len(chunk):]
            out.extend(sq[rows[j] * 5 + cols[j]] for j in range(len(chunk)))
    return "".join(out)


TRIFID_ALPHABET = UP + "+"


def trifid(text: str, key: str, op: str, period: int = 0) -> str:
    sq = keyed_alphabet(key, TRIFID_ALPHABET)
    data = "".join(c for c in text.upper() if c in TRIFID_ALPHABET)
    _direction(op)

    def coords(c: str) -> tuple[int, int, int]:
        i = sq.index(c)
        return i // 9, (i // 3) % 3, i % 3
    block = period if period > 0 else max(len(data), 1)
    out = []
    for i in range(0, len(data), block):
        chunk = data[i:i + block]
        if op == "encrypt":
            xyz = [coords(c) for c in chunk]
            seq = [t[0] for t in xyz] + [t[1] for t in xyz] + [t[2] for t in xyz]
            out.extend(sq[seq[j] * 9 + seq[j + 1] * 3 + seq[j + 2]] for j in range(0, len(seq), 3))
        else:
            flat = [v for c in chunk for v in coords(c)]
            n = len(chunk)
            a, b, c3 = flat[:n], flat[n:2 * n], flat[2 * n:]
            out.extend(sq[a[j] * 9 + b[j] * 3 + c3[j]] for j in range(n))
    return "".join(out)
