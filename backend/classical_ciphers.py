"""Classical cipher workbench for the Cryptography Lab (educational use).

Every cipher has ``encrypt`` and ``decrypt`` and is registered in REGISTRY together with a description of
its keys and options, so the web UI can build its form from the catalog instead of hard-coding it.

Design rules
  * Keys have no artificial small limit: words, numbers and key texts can be as long as the request
    allows (MAX_KEY_CHARS), integers may be arbitrarily large (Python big integers, up to MAX_INT_DIGITS
    digits), and Hill matrices up to HILL_MAX_N x HILL_MAX_N. These bounds only exist so one request
    cannot consume unbounded CPU or memory.
  * Ciphers that work letter by letter keep case, spaces and punctuation in place. Ciphers that need a
    clean alphabet (Playfair, Hill, ADFGVX ...) work on letters only and say so in ``notes``.
  * Transposition ciphers move every character (spaces and punctuation included) and add no padding,
    so decryption restores the text exactly.
  * These are historical ciphers. None of them is secure; use real cryptography for real secrets.
"""
from __future__ import annotations

import hashlib
import math
import secrets
from dataclasses import dataclass, field
from typing import Callable

MAX_KEY_CHARS = 1024 * 1024
MAX_INT_DIGITS = 4000
HILL_MAX_N = 100
ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALPHA_NO_J = "ABCDEFGHIKLMNOPQRSTUVWXYZ"


class CipherError(ValueError):
    """Raised for invalid keys, options or input; the message is shown to the user."""


# ----------------------------------------------------------------------------- helpers
def letters_only(text: str) -> str:
    return "".join(c.upper() for c in text if c.isascii() and c.isalpha())


def no_j(text: str) -> str:
    return text.replace("J", "I")


def parse_int(value: str | None, label: str, default: int | None = None) -> int:
    raw = (value or "").strip().replace("_", "")
    if not raw:
        if default is not None:
            return default
        raise CipherError(f"{label} is required")
    if len(raw.lstrip("+-")) > MAX_INT_DIGITS:
        raise CipherError(f"{label} has more than {MAX_INT_DIGITS} digits")
    try:
        return int(raw)
    except ValueError:
        raise CipherError(f"{label} must be a whole number") from None


def key_shifts(key: str, label: str = "Key") -> list[int]:
    shifts = [ord(c) - 65 for c in letters_only(key)]
    if not shifts:
        raise CipherError(f"{label} must contain at least one letter")
    return shifts


def keyword_alphabet(word: str, alphabet: str = ALPHA) -> str:
    seen: list[str] = []
    for c in letters_only(word):
        if alphabet == ALPHA_NO_J and c == "J":
            c = "I"
        if c in alphabet and c not in seen:
            seen.append(c)
    return "".join(seen) + "".join(c for c in alphabet if c not in seen)


def map_letters(text: str, fn: Callable[[int, int], int]) -> str:
    """Apply fn(letter_index, value 0-25) -> value to letters only, keeping case and everything else."""
    out: list[str] = []
    i = 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            base = 65 if ch.isupper() else 97
            out.append(chr(base + fn(i, ord(ch) - base) % 26))
            i += 1
        else:
            out.append(ch)
    return "".join(out)


class Stream:
    """Deterministic, unlimited byte stream derived from an arbitrarily long seed (SHA-256 counter mode)."""

    def __init__(self, seed: str, label: str = ""):
        self.base = hashlib.sha256((label + "\x00" + seed).encode("utf-8", "replace")).digest()
        self.counter = 0
        self.buffer = b""

    def byte(self) -> int:
        if not self.buffer:
            self.buffer = hashlib.sha256(self.base + self.counter.to_bytes(8, "big")).digest()
            self.counter += 1
        value, self.buffer = self.buffer[0], self.buffer[1:]
        return value

    def below(self, n: int) -> int:
        if n <= 1:
            return 0
        width = max(1, (n.bit_length() + 7) // 8)
        limit = (256 ** width // n) * n
        while True:
            x = int.from_bytes(bytes(self.byte() for _ in range(width)), "big")
            if x < limit:
                return x % n


def seeded_shuffle(items: list, seed: str, label: str) -> list:
    items = list(items)
    s = Stream(seed, label)
    for i in range(len(items) - 1, 0, -1):
        j = s.below(i + 1)
        items[i], items[j] = items[j], items[i]
    return items


@dataclass
class Params:
    text: str
    key: str = ""
    key2: str = ""
    key3: str = ""
    opts: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    def opt(self, name: str, default: str = "") -> str:
        value = self.opts.get(name, default)
        return default if value is None or value == "" else str(value)

    def flag(self, name: str) -> bool:
        return str(self.opts.get(name, "")).lower() in ("1", "true", "yes", "on")


# ----------------------------------------------------------------------------- A. monoalphabetic
def _affine(p: Params, a: int, b: int, decrypt: bool) -> str:
    a %= 26
    b %= 26
    if math.gcd(a, 26) != 1:
        raise CipherError("Multiplier must be coprime to 26. Valid values (mod 26): 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25")
    if decrypt:
        inv = pow(a, -1, 26)
        return map_letters(p.text, lambda i, x: inv * (x - b))
    return map_letters(p.text, lambda i, x: a * x + b)


def additive(p: Params, decrypt: bool) -> str:
    s = parse_int(p.key, "Shift", 3)
    return map_letters(p.text, lambda i, x: x - s if decrypt else x + s)


def multiplicative(p: Params, decrypt: bool) -> str:
    return _affine(p, parse_int(p.key, "Multiplier"), 0, decrypt)


def affine(p: Params, decrypt: bool) -> str:
    return _affine(p, parse_int(p.key, "Multiplier a"), parse_int(p.key2, "Shift b", 0), decrypt)


def _substitute(text: str, plain: str, cipher: str, decrypt: bool) -> str:
    table = {c: plain[i] for i, c in enumerate(cipher)} if decrypt else {c: cipher[i] for i, c in enumerate(plain)}
    out = []
    for ch in text:
        up = ch.upper()
        if ch.isascii() and ch.isalpha():
            m = table[up]
            out.append(m if ch.isupper() else m.lower())
        else:
            out.append(ch)
    return "".join(out)


def general_mono(p: Params, decrypt: bool) -> str:
    perm = letters_only(p.key)
    if len(perm) != 26 or set(perm) != set(ALPHA):
        raise CipherError("Key must be a permutation: all 26 letters A-Z, each exactly once")
    return _substitute(p.text, ALPHA, perm, decrypt)


def keyword_cipher(p: Params, decrypt: bool) -> str:
    if not letters_only(p.key):
        raise CipherError("Keyword must contain at least one letter")
    return _substitute(p.text, ALPHA, keyword_alphabet(p.key), decrypt)


def random_substitution(p: Params, decrypt: bool) -> str:
    perm = letters_only(p.key)
    if not perm:
        if decrypt:
            raise CipherError("Decryption needs the 26-letter key that was generated when the text was encrypted")
        perm = "".join(secrets.SystemRandom().sample(ALPHA, 26))
        p.extra["generated_key"] = perm
        p.notes.append("A random key was generated. Keep it: it is the only way to decrypt.")
    if len(perm) != 26 or set(perm) != set(ALPHA):
        raise CipherError("Key must be a permutation of all 26 letters, or empty to generate a random one")
    return _substitute(p.text, ALPHA, perm, decrypt)


# English letter frequencies (per 1000) used to size each letter's share of the 100 homophones.
_FREQ = dict(zip(ALPHA, [82, 15, 28, 43, 127, 22, 20, 61, 70, 2, 8, 40, 24, 67, 75, 19, 1, 60, 63, 91, 28, 10, 24, 2, 20, 1]))


def homophone_table(seed: str) -> dict[str, list[str]]:
    counts = {c: max(1, int(_FREQ[c] / 10)) for c in ALPHA}
    while sum(counts.values()) < 100:  # hand the remainder to the most frequent letters
        counts[max(ALPHA, key=lambda c: (_FREQ[c] / (counts[c] + 1)))] += 1
    while sum(counts.values()) > 100:
        counts[max((c for c in ALPHA if counts[c] > 1), key=lambda c: counts[c] / _FREQ[c])] -= 1
    numbers = seeded_shuffle([f"{n:02d}" for n in range(100)], seed, "homophonic")
    table, pos = {}, 0
    for c in ALPHA:
        table[c] = numbers[pos:pos + counts[c]]
        pos += counts[c]
    return table


def homophonic(p: Params, decrypt: bool) -> str:
    table = homophone_table(p.key)
    if decrypt:
        reverse = {n: c for c, ns in table.items() for n in ns}
        out = []
        for token in p.text.split():
            if token == "/":
                out.append(" ")
            elif token in reverse:
                out.append(reverse[token])
            else:
                raise CipherError(f"'{token[:12]}' is not a valid homophone number (use two-digit numbers 00-99 separated by spaces)")
        return "".join(out)
    stream = Stream(p.key, "homophone-choice")
    tokens, dropped = [], 0
    for ch in p.text:
        if ch.isascii() and ch.isalpha():
            options = table[ch.upper()]
            tokens.append(options[stream.below(len(options))])
        elif ch.isspace():
            if tokens and tokens[-1] != "/":
                tokens.append("/")
        else:
            dropped += 1
    p.notes.append("Output is two-digit numbers; '/' marks a word break. Decryption returns upper-case letters.")
    if dropped:
        p.notes.append(f"{dropped} character(s) that are not letters or spaces were left out.")
    p.extra["homophones_per_letter"] = {c: len(v) for c, v in table.items()}
    return " ".join(tokens)


# ----------------------------------------------------------------------------- B. polyalphabetic
def vigenere(p: Params, decrypt: bool) -> str:
    k = key_shifts(p.key)
    return map_letters(p.text, lambda i, x: x - k[i % len(k)] if decrypt else x + k[i % len(k)])


def autokey(p: Params, decrypt: bool) -> str:
    primer = key_shifts(p.key, "Primer key")
    if not decrypt:
        plain = [ord(c) - 65 for c in letters_only(p.text)]
        stream = primer + plain
        return map_letters(p.text, lambda i, x: x + stream[i])
    stream = list(primer)
    out_values: list[int] = []

    def step(i: int, x: int) -> int:
        v = (x - stream[i]) % 26
        stream.append(v)
        out_values.append(v)
        return v

    return map_letters(p.text, step)


def beaufort(p: Params, decrypt: bool) -> str:  # reciprocal: the same operation encrypts and decrypts
    k = key_shifts(p.key)
    return map_letters(p.text, lambda i, x: k[i % len(k)] - x)


def running_key(p: Params, decrypt: bool) -> str:
    k = key_shifts(p.key, "Running key text")
    need = len(letters_only(p.text))
    if len(k) < need:
        raise CipherError(f"The running key must be at least as long as the message: it has {len(k)} letters, the message has {need}")
    return map_letters(p.text, lambda i, x: x - k[i] if decrypt else x + k[i])


def one_time_pad(p: Params, decrypt: bool) -> str:
    need = len(letters_only(p.text))
    k = [ord(c) - 65 for c in letters_only(p.key)]
    if not k and not decrypt:
        k = [secrets.randbelow(26) for _ in range(need)]
        p.extra["generated_key"] = "".join(chr(65 + v) for v in k)
        p.notes.append("A truly random pad was generated. Use it once, keep it secret, and never reuse it.")
    if len(k) < need:
        raise CipherError(f"A one-time pad must be at least as long as the message: pad has {len(k)} letters, message has {need}")
    if len(k) > need:
        p.notes.append("The pad is longer than the message; only the first letters were used.")
    return map_letters(p.text, lambda i, x: x - k[i] if decrypt else x + k[i])


def gronsfeld(p: Params, decrypt: bool) -> str:
    digits = [int(c) for c in p.key if c.isdigit()]
    if not digits:
        raise CipherError("Key must contain at least one digit (0-9)")
    return map_letters(p.text, lambda i, x: x - digits[i % len(digits)] if decrypt else x + digits[i % len(digits)])


def trithemius(p: Params, decrypt: bool) -> str:
    start = parse_int(p.key, "Starting shift", 0)
    return map_letters(p.text, lambda i, x: x - (i + start) if decrypt else x + (i + start))


def porta(p: Params, decrypt: bool) -> str:  # reciprocal
    k = key_shifts(p.key)

    def f(i: int, x: int) -> int:
        j = k[i % len(k)] // 2
        return 13 + (x + j) % 13 if x < 13 else (x - 13 - j) % 13

    return map_letters(p.text, f)


def alberti(p: Params, decrypt: bool) -> str:
    index = key_shifts(p.key, "Index letters")
    inner = keyword_alphabet(p.key2)
    pos = {c: i for i, c in enumerate(inner)}
    if decrypt:
        return map_letters(p.text, lambda i, x: (pos[ALPHA[x]] - index[i % len(index)]) % 26)
    return map_letters(p.text, lambda i, x: ord(inner[(x + index[i % len(index)]) % 26]) - 65)


# ----------------------------------------------------------------------------- C. polygraphic
def _grid(word: str, alphabet: str = ALPHA_NO_J) -> list[str]:
    return list(keyword_alphabet(word, alphabet))


def _pad_even(letters: str, p: Params) -> str:
    if len(letters) % 2:
        letters += "X"
        p.notes.append("An X was added to complete the last pair.")
    return letters


def _clean(p: Params, decrypt: bool, merge_j: bool = True) -> str:
    letters = letters_only(p.text)
    if merge_j:
        letters = no_j(letters)
    ignored = sum(1 for c in p.text if not (c.isascii() and c.isalpha()))
    p.notes.append("Only letters are enciphered" + (" (J is treated as I)" if merge_j else "")
                   + "; the result is upper-case without spaces."
                   + (f" {ignored} other character(s) were left out." if ignored else ""))
    return letters


def playfair(p: Params, decrypt: bool) -> str:
    sq = _grid(p.key)
    pos = {c: divmod(i, 5) for i, c in enumerate(sq)}
    s = _clean(p, decrypt)
    if decrypt:
        if len(s) % 2:
            raise CipherError("Playfair ciphertext must have an even number of letters")
        pairs = [(s[i], s[i + 1]) for i in range(0, len(s), 2)]
        if any(a == b for a, b in pairs):
            raise CipherError("Playfair ciphertext never contains a doubled pair; check the text")
        step = -1
    else:
        pairs, i = [], 0
        while i < len(s):
            a = s[i]
            if i + 1 < len(s) and s[i + 1] != a:
                pairs.append((a, s[i + 1]))
                i += 2
            elif i + 1 < len(s):
                pairs.append((a, "X" if a != "X" else "Q"))
                i += 1
            else:
                pairs.append((a, "X" if a != "X" else "Q"))
                i += 1
        step = 1
        p.notes.append("Doubled letters and an odd last letter are separated with X (or Q). Remove such fillers by eye after decrypting.")
    out = []
    for a, b in pairs:
        (r1, c1), (r2, c2) = pos[a], pos[b]
        if r1 == r2:
            out += [sq[r1 * 5 + (c1 + step) % 5], sq[r2 * 5 + (c2 + step) % 5]]
        elif c1 == c2:
            out += [sq[((r1 + step) % 5) * 5 + c1], sq[((r2 + step) % 5) * 5 + c2]]
        else:
            out += [sq[r1 * 5 + c2], sq[r2 * 5 + c1]]
    return "".join(out)


def _matrix_from_key(key: str) -> list[list[int]]:
    import re
    if any(c.isdigit() for c in key):
        numbers = [parse_int(t, "Matrix entry") for t in re.findall(r"-?\d+", key)]
    else:
        numbers = [ord(c) - 65 for c in letters_only(key)]
    if not numbers:
        raise CipherError("Key must be a square matrix: n x n letters (for example GYBNQKURP) or n x n numbers")
    n = math.isqrt(len(numbers))
    if n * n != len(numbers):
        raise CipherError(f"A Hill key needs n x n entries (4, 9, 16, 25 ...); you gave {len(numbers)}")
    if n > HILL_MAX_N:
        raise CipherError(f"Hill matrices are limited to {HILL_MAX_N} x {HILL_MAX_N} here")
    return [[numbers[r * n + c] % 26 for c in range(n)] for r in range(n)]


def _inverse_mod_prime(m: list[list[int]], q: int) -> list[list[int]] | None:
    n = len(m)
    a = [[x % q for x in row] + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(m)]
    for col in range(n):
        pivot = next((r for r in range(col, n) if a[r][col] % q), None)
        if pivot is None:
            return None
        a[col], a[pivot] = a[pivot], a[col]
        inv = pow(a[col][col], -1, q)
        a[col] = [(x * inv) % q for x in a[col]]
        for r in range(n):
            if r != col and a[r][col]:
                f = a[r][col]
                a[r] = [(x - f * y) % q for x, y in zip(a[r], a[col])]
    return [row[n:] for row in a]


def hill_inverse(m: list[list[int]]) -> list[list[int]]:
    inv2, inv13 = _inverse_mod_prime(m, 2), _inverse_mod_prime(m, 13)
    if inv2 is None or inv13 is None:
        raise CipherError("This matrix is not invertible modulo 26 (its determinant shares a factor with 26), so it cannot decrypt")
    n = len(m)
    return [[inv13[r][c] + 13 * ((inv2[r][c] - inv13[r][c]) % 2) for c in range(n)] for r in range(n)]


def hill(p: Params, decrypt: bool) -> str:
    m = _matrix_from_key(p.key)
    n = len(m)
    if decrypt:
        m = hill_inverse(m)
    else:
        hill_inverse(m)  # fail early if the key could never be decrypted
    s = _clean(p, decrypt, merge_j=False)
    if decrypt:
        if len(s) % n:
            raise CipherError(f"Hill ciphertext length must be a multiple of {n}")
    elif len(s) % n:
        pad = n - len(s) % n
        s += "X" * pad
        p.notes.append(f"{pad} X added to fill the last block of {n}.")
    vals = [ord(c) - 65 for c in s]
    out = []
    for i in range(0, len(vals), n):
        block = vals[i:i + n]
        out += [chr(65 + sum(m[r][c] * block[c] for c in range(n)) % 26) for r in range(n)]
    p.extra["matrix_size"] = n
    return "".join(out)


def four_square(p: Params, decrypt: bool) -> str:
    tr, bl = _grid(p.key), _grid(p.key2)
    plain = list(ALPHA_NO_J)
    s = _clean(p, decrypt)
    if decrypt and len(s) % 2:
        raise CipherError("Ciphertext must have an even number of letters")
    s = _pad_even(s, p) if not decrypt else s
    out = []
    for i in range(0, len(s), 2):
        a, b = s[i], s[i + 1]
        if not decrypt:
            r1, c1 = divmod(plain.index(a), 5)
            r2, c2 = divmod(plain.index(b), 5)
            out += [tr[r1 * 5 + c2], bl[r2 * 5 + c1]]
        else:
            r1, c2 = divmod(tr.index(a), 5)
            r2, c1 = divmod(bl.index(b), 5)
            out += [plain[r1 * 5 + c1], plain[r2 * 5 + c2]]
    return "".join(out)


def two_square(p: Params, decrypt: bool) -> str:
    left, right = _grid(p.key), _grid(p.key2)
    s = _clean(p, decrypt)
    if decrypt and len(s) % 2:
        raise CipherError("Ciphertext must have an even number of letters")
    s = _pad_even(s, p) if not decrypt else s
    out = []
    for i in range(0, len(s), 2):
        a, b = s[i], s[i + 1]
        if not decrypt:
            r1, c1 = divmod(left.index(a), 5)
            r2, c2 = divmod(right.index(b), 5)
            out += [right[r1 * 5 + c2], left[r2 * 5 + c1]]
        else:
            r1, c2 = divmod(right.index(a), 5)
            r2, c1 = divmod(left.index(b), 5)
            out += [left[r1 * 5 + c1], right[r2 * 5 + c2]]
    p.notes.append("Horizontal two-square: the two keyed squares sit side by side.")
    return "".join(out)


def _blocks(seq: str, period: int):
    size = period if period > 0 else max(len(seq), 1)
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def _period(p: Params) -> int:
    n = parse_int(p.opt("period"), "Period", 0)
    if n < 0:
        raise CipherError("Period must be 0 (whole message) or a positive number")
    return n


def bifid(p: Params, decrypt: bool) -> str:
    sq = _grid(p.key)
    period = _period(p)
    s = _clean(p, decrypt)
    out = []
    for block in _blocks(s, period):
        coords = [divmod(sq.index(c), 5) for c in block]
        if not decrypt:
            flat = [r for r, _ in coords] + [c for _, c in coords]
            out += [sq[flat[i] * 5 + flat[i + 1]] for i in range(0, len(flat), 2)]
        else:
            flat = [x for r, c in coords for x in (r, c)]
            n = len(block)
            out += [sq[flat[i] * 5 + flat[n + i]] for i in range(n)]
    return "".join(out)


TRIFID_ALPHA = ALPHA + "."


def trifid(p: Params, decrypt: bool) -> str:
    cube = keyword_alphabet(p.key, ALPHA)
    cube = cube + "." if "." not in cube else cube
    period = _period(p)
    s = "".join(c for c in p.text.upper() if c in TRIFID_ALPHA)
    p.notes.append("Trifid uses a 27-symbol alphabet: A-Z plus '.'; other characters were left out. Output is upper-case.")
    out = []
    for block in _blocks(s, period):
        coords = [(cube.index(c) // 9, (cube.index(c) // 3) % 3, cube.index(c) % 3) for c in block]
        n = len(block)
        if not decrypt:
            flat = [t[0] for t in coords] + [t[1] for t in coords] + [t[2] for t in coords]
            out += [cube[flat[i] * 9 + flat[i + 1] * 3 + flat[i + 2]] for i in range(0, len(flat), 3)]
        else:
            flat = [x for t in coords for x in t]
            out += [cube[flat[i] * 9 + flat[n + i] * 3 + flat[2 * n + i]] for i in range(n)]
    return "".join(out)


# ----------------------------------------------------------------------------- D. transposition
def _apply_order(text: str, order: list[int], decrypt: bool) -> str:
    if not decrypt:
        return "".join(text[i] for i in order)
    out = [""] * len(text)
    for j, i in enumerate(order):
        out[i] = text[j]
    return "".join(out)


def _key_chars(key: str, label: str = "Key") -> list[str]:
    chars = [c.casefold() for c in key if not c.isspace()]
    if not chars:
        raise CipherError(f"{label} is required")
    return chars


def columnar_order(key: str, n: int, label: str = "Key") -> list[int]:
    chars = _key_chars(key, label)
    k = len(chars)
    order: list[int] = []
    for c in sorted(range(k), key=lambda c: (chars[c], c)):
        order.extend(range(c, n, k))
    return order


def _ragged_check(order: list[int], n: int) -> list[int]:
    return order


def rail_fence(p: Params, decrypt: bool) -> str:
    rails = parse_int(p.key, "Number of rails")
    offset = parse_int(p.opt("offset"), "Offset", 0)
    n = len(p.text)
    if rails < 1:
        raise CipherError("Number of rails must be at least 1")
    if rails == 1 or n == 0:
        return p.text
    period = 2 * (rails - 1)

    def rail_of(i: int) -> int:
        k = (i + offset) % period
        return k if k < rails else period - k

    order = sorted(range(n), key=lambda i: (rail_of(i), i))
    return _apply_order(p.text, order, decrypt)


def columnar(p: Params, decrypt: bool) -> str:
    return _apply_order(p.text, columnar_order(p.key, len(p.text)), decrypt)


def double_columnar(p: Params, decrypt: bool) -> str:
    k1, k2 = p.key, p.key2 or p.key
    n = len(p.text)
    first, second = columnar_order(k1, n, "First key"), columnar_order(k2, n, "Second key")
    if decrypt:
        return _apply_order(_apply_order(p.text, second, True), first, True)
    return _apply_order(_apply_order(p.text, first, False), second, False)


def myszkowski(p: Params, decrypt: bool) -> str:
    chars = _key_chars(p.key)
    k, n = len(chars), len(p.text)
    order: list[int] = []
    for ch in sorted(set(chars)):
        group = [c for c in range(k) if chars[c] == ch]
        for r in range(0, n, k):
            order.extend(r + c for c in group if r + c < n)
    return _apply_order(p.text, order, decrypt)


def scytale(p: Params, decrypt: bool) -> str:
    d = parse_int(p.key, "Letters per turn")
    if d < 1:
        raise CipherError("Letters per turn must be at least 1")
    n = len(p.text)
    d = min(d, max(n, 1))
    order = [i for j in range(d) for i in range(j, n, d)]
    return _apply_order(p.text, order, decrypt)


def _spiral(rows: int, cols: int, clockwise: bool) -> list[tuple[int, int]]:
    top, bottom, left, right = 0, rows - 1, 0, cols - 1
    cells: list[tuple[int, int]] = []
    while top <= bottom and left <= right:
        if clockwise:
            cells += [(top, c) for c in range(left, right + 1)]
            cells += [(r, right) for r in range(top + 1, bottom + 1)]
            if top < bottom:
                cells += [(bottom, c) for c in range(right - 1, left - 1, -1)]
            if left < right:
                cells += [(r, left) for r in range(bottom - 1, top, -1)]
        else:
            cells += [(r, left) for r in range(top, bottom + 1)]
            cells += [(bottom, c) for c in range(left + 1, right + 1)]
            if left < right:
                cells += [(r, right) for r in range(bottom - 1, top - 1, -1)]
            if top < bottom:
                cells += [(top, c) for c in range(right - 1, left, -1)]
        top, bottom, left, right = top + 1, bottom - 1, left + 1, right - 1
    return cells


def route(p: Params, decrypt: bool) -> str:
    cols = parse_int(p.key, "Number of columns")
    if cols < 1:
        raise CipherError("Number of columns must be at least 1")
    n = len(p.text)
    if n == 0:
        return p.text
    cols = min(cols, n)
    rows = -(-n // cols)
    kind = p.opt("route", "spiral_cw")
    if kind == "spiral_cw":
        cells = _spiral(rows, cols, True)
    elif kind == "spiral_ccw":
        cells = _spiral(rows, cols, False)
    elif kind == "snake_rows":
        cells = [(r, c) for r in range(rows) for c in (range(cols) if r % 2 == 0 else range(cols - 1, -1, -1))]
    elif kind == "snake_cols":
        cells = [(r, c) for c in range(cols) for r in (range(rows) if c % 2 == 0 else range(rows - 1, -1, -1))]
    else:
        raise CipherError("Unknown route")
    order = [r * cols + c for r, c in cells if r * cols + c < n]
    p.notes.append(f"Grid: {rows} rows x {cols} columns, filled row by row, read along the route. No padding is added.")
    return _apply_order(p.text, order, decrypt)


def disrupted(p: Params, decrypt: bool) -> str:
    chars = _key_chars(p.key)
    k, n = len(chars), len(p.text)
    by_rank = sorted(range(k), key=lambda c: (chars[c], c))
    rows = -(-n // k) if n else 0
    phase1, phase2 = [], []
    for r in range(rows):
        boundary = by_rank[r % k]
        for c in range(k):
            cell = r * k + c
            if cell < n:
                (phase1 if c <= boundary else phase2).append(cell)
    fill = phase1 + phase2
    cell_to_plain = {cell: j for j, cell in enumerate(fill)}
    read = columnar_order(p.key, n)
    order = [cell_to_plain[cell] for cell in read]
    p.notes.append("Disrupted: the first pass fills a staircase pattern set by the key, the second pass fills the remaining cells.")
    return _apply_order(p.text, order, decrypt)


def grille_holes(seed: str, n: int) -> set[tuple[int, int]]:
    h = n // 2
    stream = Stream(seed, "grille")
    holes = set()
    for r in range(h):
        for c in range(h):
            orbit = [(r, c), (c, n - 1 - r), (n - 1 - r, n - 1 - c), (n - 1 - c, r)]
            holes.add(orbit[stream.below(4)])
    return holes


def grille(p: Params, decrypt: bool) -> str:
    n = parse_int(p.opt("size"), "Grille size", 6)
    if n < 2 or n % 2:
        raise CipherError("Grille size must be an even number of at least 2")
    if n > 200:
        raise CipherError("Grille size is limited to 200 here")
    holes = grille_holes(p.key, n)
    fill: list[int] = []
    current = holes
    for _ in range(4):
        fill += [r * n + c for r, c in sorted(current)]
        current = {(c, n - 1 - r) for r, c in current}
    block = n * n
    text = p.text
    if decrypt:
        if len(text) % block:
            raise CipherError(f"Grille ciphertext length must be a multiple of {block} (size {n} x {n})")
    elif len(text) % block:
        pad = block - len(text) % block
        text += "X" * pad
        p.notes.append(f"{pad} X added to fill the last {n} x {n} block.")
    order_in_block = [0] * block
    for j, cell in enumerate(fill):
        order_in_block[cell] = j
    out = []
    for start in range(0, len(text), block):
        chunk = text[start:start + block]
        if decrypt:
            out.append("".join(chunk[cell] for cell in fill))
        else:
            out.append("".join(chunk[order_in_block[cell]] for cell in range(block)))
    p.extra["grille"] = ["".join("#" if (r, c) in holes else "." for c in range(n)) for r in range(n)]
    p.notes.append("The grille map in 'grille' shows the holes (#) of the starting position; it is derived from the key.")
    return "".join(out)


# ----------------------------------------------------------------------------- E. fractionating and combined
DIGITS = "0123456789"
ALPHANUM = ALPHA + DIGITS


def mixed_alphabet(word: str, alphabet: str) -> str:
    seen: list[str] = []
    for c in word.upper():
        if alphabet == ALPHA_NO_J and c == "J":
            c = "I"
        if c in alphabet and c not in seen:
            seen.append(c)
    return "".join(seen) + "".join(c for c in alphabet if c not in seen)


def _adfg(p: Params, decrypt: bool, labels: str, alphabet: str) -> str:
    size = len(labels)
    square = mixed_alphabet(p.key2, alphabet)
    n_chars = len(p.text)
    if decrypt:
        s = "".join(c for c in p.text.upper() if c in labels)
        if len(s) % 2:
            raise CipherError(f"A {labels} ciphertext has an even number of letters; yours has {len(s)}")
        pre = _apply_order(s, columnar_order(p.key, len(s), "Transposition key"), True)
        out = []
        for i in range(0, len(pre), 2):
            out.append(square[labels.index(pre[i]) * size + labels.index(pre[i + 1])])
        return "".join(out)
    cleaned = no_j(p.text.upper()) if alphabet == ALPHA_NO_J else p.text.upper()
    s = "".join(c for c in cleaned if c in alphabet)
    if n_chars - len(s):
        p.notes.append(f"{n_chars - len(s)} character(s) outside the {alphabet[:3]}... alphabet were left out.")
    frac = "".join(labels[square.index(c) // size] + labels[square.index(c) % size] for c in s)
    return _apply_order(frac, columnar_order(p.key, len(frac), "Transposition key"), False)


def adfgvx(p: Params, decrypt: bool) -> str:
    return _adfg(p, decrypt, "ADFGVX", ALPHANUM)


def adfgx(p: Params, decrypt: bool) -> str:
    return _adfg(p, decrypt, "ADFGX", ALPHA_NO_J)


def _chain_digits(seed: str, n: int) -> list[int]:
    seq = [int(c) for c in seed if c.isdigit()]
    if len(seq) < 2:
        raise CipherError("The number key needs at least 2 digits")
    i = 0
    while len(seq) < n + i + 2 and len(seq) < n:
        seq.append((seq[i] + seq[i + 1]) % 10)
        i += 1
    return seq


def _checkerboard(word: str, blanks: tuple[int, int]) -> tuple[dict[str, str], dict[str, str]]:
    symbols = keyword_alphabet(word) + "./"
    top_cols = [d for d in range(10) if d not in blanks]
    enc: dict[str, str] = {}
    for sym, col in zip(symbols[:8], top_cols):
        enc[sym] = str(col)
    for k, prefix in enumerate(blanks):
        for sym, col in zip(symbols[8 + 10 * k: 18 + 10 * k], range(10)):
            enc[sym] = f"{prefix}{col}"
    return enc, {v: k for k, v in enc.items()}


def vic(p: Params, decrypt: bool) -> str:
    raw = p.opt("blanks", "3,7").replace(" ", "")
    try:
        b = tuple(int(x) for x in raw.split(","))
        assert len(b) == 2 and b[0] != b[1] and all(0 <= x <= 9 for x in b)
    except (ValueError, AssertionError):
        raise CipherError("Blank columns must be two different digits, for example 3,7") from None
    enc, dec = _checkerboard(p.key, b)  # type: ignore[arg-type]
    if not [c for c in p.key2 if c.isdigit()]:
        raise CipherError("The number key is required (digits only, at least 2)")
    p.notes.append("Educational VIC-style cipher: straddling checkerboard, digit chain-addition and a columnar transposition. "
                   "The historical VIC used more key-derivation steps.")
    if not decrypt:
        s = "".join(c for c in no_j(p.text.upper()) if c in ALPHA) if False else "".join(c for c in p.text.upper() if c in ALPHA)
        digits = "".join(enc[c] for c in s)
        stream = _chain_digits(p.key2, len(digits))
        added = "".join(str((int(d) + stream[i]) % 10) for i, d in enumerate(digits))
        return _apply_order(added, columnar_order(p.key3, len(added), "Transposition key"), False)
    s = "".join(c for c in p.text if c.isdigit())
    undone = _apply_order(s, columnar_order(p.key3, len(s), "Transposition key"), True)
    stream = _chain_digits(p.key2, len(undone))
    digits = "".join(str((int(d) - stream[i]) % 10) for i, d in enumerate(undone))
    out, i = [], 0
    while i < len(digits):
        token = digits[i]
        if int(token) in b:
            if i + 1 >= len(digits):
                raise CipherError("The ciphertext ends in the middle of a checkerboard code; check the keys")
            token = digits[i:i + 2]
            i += 2
        else:
            i += 1
        if token not in dec:
            raise CipherError("Decryption produced a code that is not on the checkerboard; check the keys")
        out.append(dec[token])
    return "".join(out)


# ----------------------------------------------------------------------------- F. other classical
def _xor_key_bytes(p: Params, need: int) -> bytes:
    fmt = p.opt("key_format", "text")
    if fmt == "hex":
        try:
            return bytes.fromhex("".join(p.key.split()))
        except ValueError:
            raise CipherError("The key is not valid hexadecimal") from None
    return p.key.encode("utf-8")


def vernam(p: Params, decrypt: bool) -> str:
    if decrypt:
        try:
            data = bytes.fromhex("".join(p.text.split()))
        except ValueError:
            raise CipherError("Vernam ciphertext must be hexadecimal (as produced by encryption)") from None
    else:
        data = p.text.encode("utf-8")
    key = _xor_key_bytes(p, len(data))
    if not key and not decrypt:
        key = secrets.token_bytes(len(data))
        p.extra["generated_key"] = key.hex()
        p.notes.append("A random key was generated (shown as hex). Use key format 'hex' to decrypt; never reuse it.")
    if not key:
        raise CipherError("A key is required")
    if len(key) < len(data):
        if not p.flag("repeat_key"):
            raise CipherError(f"The key must be at least as long as the message ({len(key)} < {len(data)} bytes). "
                              "Tick 'repeat the key' to allow a repeating-key XOR (much weaker).")
        p.notes.append("The key was repeated: this is repeating-key XOR, not a true Vernam/one-time pad.")
    mixed = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return mixed.decode("utf-8", errors="replace") if decrypt else mixed.hex()


ROTORS = {
    "I": ("EKMFLGDQVZNTOWYHXUBSPAIBRCJ", "Q"), "II": ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
    "III": ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V"), "IV": ("ESOVPZJAYQUIRHXLNFTGKDCMWB", "J"),
    "V": ("VZBRGITYUPSDNHLXAWMJQOFECK", "Z"), "VI": ("JPGVOUMFYQBENHZRDKASXLICTW", "ZM"),
    "VII": ("NZJHGRCXMYSWBOUFAIVLPEKQDT", "ZM"), "VIII": ("FKQHTLXOCBJSPDZRAMEWNIUYGV", "ZM"),
}
REFLECTORS = {"B": "YRUHQSLDPXNGOKMIEBFZCWVJAT", "C": "FVPJIAOYEDRZXWGCTKUQSBNMHL"}


def _letter_triplet(text: str, label: str, default: str = "") -> list[int]:
    import re
    raw = (text or default).strip()
    nums = re.findall(r"\d+", raw)
    if nums and not any(c.isalpha() for c in raw):
        vals = [(int(x) - 1) % 26 for x in nums]
    else:
        vals = [ord(c) - 65 for c in letters_only(raw)]
    if len(vals) != 3:
        raise CipherError(f"{label} needs exactly 3 values, for example AAA (or 1 1 1 for ring settings)")
    return vals


def enigma(p: Params, decrypt: bool) -> str:  # reciprocal
    names = [t.upper() for t in p.key.replace(",", " ").split()]
    if len(names) != 3 or any(n not in ROTORS for n in names):
        raise CipherError("Rotors: choose 3 from I, II, III, IV, V, VI, VII, VIII, left to right (for example: I II III)")
    if len(set(names)) != 3:
        raise CipherError("Each rotor can be used only once")
    rings = _letter_triplet(p.key2, "Ring settings", "AAA")
    pos = _letter_triplet(p.key3, "Start positions", "AAA")
    reflector = REFLECTORS.get(p.opt("reflector", "B").upper())
    if not reflector:
        raise CipherError("Reflector must be B or C")
    plug = list(range(26))
    seen: set[str] = set()
    pairs = [t.upper() for t in p.opt("plugboard").replace(",", " ").split()]
    if len(pairs) > 13:
        raise CipherError("An Enigma plugboard has at most 13 cables")
    for pair in pairs:
        if len(pair) != 2 or not pair.isalpha() or pair[0] == pair[1] or seen & set(pair):
            raise CipherError(f"Invalid plugboard pair '{pair}': use two different letters, each letter only once")
        seen |= set(pair)
        a, b = ord(pair[0]) - 65, ord(pair[1]) - 65
        plug[a], plug[b] = b, a
    wiring = [[ord(c) - 65 for c in ROTORS[n][0]] for n in names]
    inverse = [[w.index(i) for i in range(26)] for w in wiring]
    notches = [{ord(c) - 65 for c in ROTORS[n][1]} for n in names]
    refl = [ord(c) - 65 for c in reflector]

    def through(table: list[int], k: int, signal: int) -> int:
        return (table[(signal + pos[k] - rings[k]) % 26] - pos[k] + rings[k]) % 26

    out = []
    count = 0
    for ch in p.text:
        if not (ch.isascii() and ch.isalpha()):
            out.append(ch)
            continue
        if pos[1] in notches[1]:
            pos[0] = (pos[0] + 1) % 26
            pos[1] = (pos[1] + 1) % 26
        elif pos[2] in notches[2]:
            pos[1] = (pos[1] + 1) % 26
        pos[2] = (pos[2] + 1) % 26
        x = plug[ord(ch.upper()) - 65]
        for k in (2, 1, 0):
            x = through(wiring[k], k, x)
        x = refl[x]
        for k in (0, 1, 2):
            x = through(inverse[k], k, x)
        out.append(chr(65 + plug[x]))
        count += 1
    p.extra["final_positions"] = "".join(chr(65 + v) for v in pos)
    p.notes.append("Enigma I/M3 model. It is reciprocal: running the ciphertext through the same settings gives back the plaintext. "
                   "Letters come out upper-case; other characters pass through unchanged.")
    return "".join(out)


def jefferson(p: Params, decrypt: bool) -> str:
    count = parse_int(p.opt("disks"), "Number of disks", 36)
    if not 1 <= count <= 1000:
        raise CipherError("Number of disks must be between 1 and 1000")
    offset = parse_int(p.opt("offset"), "Row offset", 1) % 26
    if offset == 0:
        raise CipherError("Row offset must not be a multiple of 26 (the ciphertext would equal the plaintext)")
    disks = [seeded_shuffle(list(ALPHA), p.key, f"jefferson-disk-{i}") for i in range(count)]
    if p.key2.strip():
        try:
            order = [int(x) - 1 for x in p.key2.replace(",", " ").split()]
        except ValueError:
            raise CipherError("Disk order must be numbers, for example 3 1 2") from None
        if sorted(order) != list(range(count)):
            raise CipherError(f"Disk order must use each number from 1 to {count} exactly once")
    else:
        order = seeded_shuffle(list(range(count)), p.key, "jefferson-order")

    def f(i: int, x: int) -> int:
        disk = disks[order[i % count]]
        idx = disk.index(ALPHA[x])
        return ord(disk[(idx - offset if decrypt else idx + offset) % 26]) - 65

    p.notes.append(f"{count} disks, each with its own scrambled alphabet derived from the key; the order of the disks is part of the key.")
    return map_letters(p.text, f)


_ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split()
_TENS = "_ _ twenty thirty forty fifty sixty seventy eighty ninety".split()
_SCALES = ["", "thousand", "million", "billion", "trillion", "quadrillion", "quintillion", "sextillion", "septillion", "octillion",
           "nonillion", "decillion", "undecillion", "duodecillion", "tredecillion", "quattuordecillion", "quindecillion", "sexdecillion",
           "septendecillion", "octodecillion", "novemdecillion", "vigintillion", "unvigintillion", "duovigintillion"]


def number_words(n: int) -> str:
    if n < 0:
        raise CipherError("The Bazeries number must be positive")
    if n < 20:
        return _ONES[n]
    parts: list[str] = []
    chunks = []
    while n:
        n, r = divmod(n, 1000)
        chunks.append(r)
    if len(chunks) > len(_SCALES):
        raise CipherError(f"The Bazeries number is limited to {len(_SCALES) * 3} digits here")
    for idx in range(len(chunks) - 1, -1, -1):
        c = chunks[idx]
        if not c:
            continue
        words = []
        if c >= 100:
            words += [_ONES[c // 100], "hundred"]
            c %= 100
        if c >= 20:
            words.append(_TENS[c // 10] + ("-" + _ONES[c % 10] if c % 10 else ""))
        elif c:
            words.append(_ONES[c])
        if _SCALES[idx]:
            words.append(_SCALES[idx])
        parts += words
    return " ".join(parts)


def bazeries(p: Params, decrypt: bool) -> str:
    number = parse_int(p.key, "Number")
    if number <= 0:
        raise CipherError("The Bazeries number must be positive")
    words = number_words(number)
    keyed = keyword_alphabet(words, ALPHA_NO_J)
    plain_square = [ALPHA_NO_J[c * 5 + r] for r in range(5) for c in range(5)]  # alphabet written down the columns
    to_cipher = dict(zip(plain_square, keyed))  # same cell in the row-written keyed square
    to_plain = {v: k for k, v in to_cipher.items()}
    s = _clean(p, decrypt)
    lengths = [int(d) or 10 for d in str(number)]
    groups, pos, i = [], 0, 0
    while pos < len(s):
        size = lengths[i % len(lengths)]
        groups.append(s[pos:pos + size])
        pos += size
        i += 1
    p.extra["keyword_from_number"] = words
    p.notes.append("The number is spelled in English to build the keyed square, and its digits give the group lengths whose letters are reversed.")
    table = to_plain if decrypt else to_cipher
    if decrypt:
        return "".join("".join(table[c] for c in g)[::-1] for g in groups)
    return "".join("".join(table[c] for c in g[::-1]) for g in groups)


def nihilist(p: Params, decrypt: bool) -> str:
    sq = _grid(p.key2)
    key = no_j(letters_only(p.key))
    if not key:
        raise CipherError("The additive keyword must contain at least one letter")
    code = {c: (i // 5 + 1) * 10 + (i % 5 + 1) for i, c in enumerate(sq)}
    back = {v: k for k, v in code.items()}
    if decrypt:
        out = []
        for i, token in enumerate(p.text.split()):
            if not token.isdigit():
                raise CipherError(f"'{token[:12]}' is not a number")
            value = int(token) - code[key[i % len(key)]]
            if value not in back:
                raise CipherError("A number does not decode to a square position; check both keys")
            out.append(back[value])
        return "".join(out)
    s = _clean(p, decrypt)
    p.notes.append("Output is numbers separated by spaces (each is a square coordinate plus a key coordinate).")
    return " ".join(str(code[c] + code[key[i % len(key)]]) for i, c in enumerate(s))


def chaocipher(p: Params, decrypt: bool) -> str:
    left = keyword_alphabet(p.key)
    right = keyword_alphabet(p.key2)

    def f(i: int, x: int) -> int:
        nonlocal left, right
        letter = ALPHA[x]
        if decrypt:
            idx = left.index(letter)
            plain, cipher = right[idx], letter
        else:
            idx = right.index(letter)
            plain, cipher = letter, left[idx]
        k = left.index(cipher)
        left = left[k:] + left[:k]
        left = left[0] + left[2:14] + left[1] + left[14:]
        k = right.index(plain)
        right = right[k:] + right[:k]
        right = right[1:] + right[:1]
        right = right[:2] + right[3:14] + right[2] + right[14:]
        return ord(plain if decrypt else cipher) - 65

    result = map_letters(p.text, f)
    p.notes.append("Chaocipher (Byrne): both alphabets are permuted after every letter, so the cipher alphabet never repeats.")
    return result
