"""Transposition, fractionating and historical/machine ciphers.

Transposition ciphers are expressed as a permutation: order(n) lists, for every output position, which input
position it takes. Encrypting applies the permutation and decrypting applies its inverse, so every
transposition cipher here is automatically reversible. Keys have no length limit.
"""
from __future__ import annotations

import hashlib
import math
import random
import secrets

from .substitution import (
    UP, UP_NO_J, CipherError, _direction, int_mod, keyed_alphabet, letters_only, square,
)


# ------------------------------------------------------------------ permutation core
def apply_order(text: str, order: list[int], op: str) -> str:
    _direction(op)
    if op == "encrypt":
        return "".join(text[i] for i in order)
    out = [""] * len(text)
    for k, i in enumerate(order):
        out[i] = text[k]
    return "".join(out)


def _prep(text: str, keep_all: bool) -> str:
    """Transposition works on every character when keep_all, otherwise on letters/digits only."""
    return text if keep_all else "".join(c for c in text.upper() if c.isalnum() and c.isascii())


def _column_rank(key: str) -> list[int]:
    chars = [c for c in key.upper() if not c.isspace()]
    if not chars:
        raise CipherError("The key must not be empty")
    return sorted(range(len(chars)), key=lambda i: (chars[i], i))


def columnar_order(n: int, key: str) -> list[int]:
    ncols = len(_column_rank(key))
    order = []
    for col in _column_rank(key):
        order.extend(range(col, n, ncols))
    return order


def myszkowski_order(n: int, key: str) -> list[int]:
    chars = [c for c in key.upper() if not c.isspace()]
    if not chars:
        raise CipherError("The key must not be empty")
    ncols = len(chars)
    order: list[int] = []
    for letter in sorted(set(chars)):
        cols = [i for i, c in enumerate(chars) if c == letter]
        for r in range(math.ceil(n / ncols)):
            order.extend(r * ncols + c for c in cols if r * ncols + c < n)
    return order


def rail_order(n: int, rails: int, offset: int = 0) -> list[int]:
    if rails < 2:
        raise CipherError("Rail fence needs at least 2 rails")
    if rails >= n:
        return list(range(n))
    cycle = 2 * (rails - 1)
    rows: list[list[int]] = [[] for _ in range(rails)]
    for i in range(n):
        p = (i + offset) % cycle
        rows[p if p < rails else cycle - p].append(i)
    return [i for row in rows for i in row]


def _grid_text(text: str, ncols: int, pad: str = "X") -> str:
    if ncols < 1:
        raise CipherError("The number of columns must be at least 1")
    return text + pad * (-len(text) % ncols)


def spiral_order(rows: int, cols: int, clockwise: bool = True) -> list[int]:
    seen = [[False] * cols for _ in range(rows)]
    dirs = [(0, 1), (1, 0), (0, -1), (-1, 0)] if clockwise else [(1, 0), (0, 1), (-1, 0), (0, -1)]
    r = c = d = 0
    out = []
    for _ in range(rows * cols):
        out.append(r * cols + c)
        seen[r][c] = True
        nr, nc = r + dirs[d][0], c + dirs[d][1]
        if not (0 <= nr < rows and 0 <= nc < cols) or seen[nr][nc]:
            d = (d + 1) % 4
            nr, nc = r + dirs[d][0], c + dirs[d][1]
        r, c = nr, nc
    return out


def route_order(rows: int, cols: int, route: str) -> list[int]:
    if route == "spiral-cw":
        return spiral_order(rows, cols, True)
    if route == "spiral-ccw":
        return spiral_order(rows, cols, False)
    if route == "snake-vertical":
        return [r * cols + c for c in range(cols) for r in (range(rows) if c % 2 == 0 else range(rows - 1, -1, -1))]
    if route == "snake-horizontal":
        return [r * cols + c for r in range(rows) for c in (range(cols) if r % 2 == 0 else range(cols - 1, -1, -1))]
    if route == "column-up":
        return [r * cols + c for c in range(cols) for r in range(rows - 1, -1, -1)]
    raise CipherError("route must be spiral-cw, spiral-ccw, snake-vertical, snake-horizontal or column-up")


def disrupted_order(n: int, key: str) -> list[int]:
    """Columnar transposition whose grid is filled in two passes: first every cell to the right of a
    staircase, then the cells the staircase hid. The staircase is what 'disrupts' the regular fill."""
    rank = _column_rank(key)
    ncols = len(rank)
    rows = math.ceil(n / ncols)
    cells = [(r, c) for r in range(rows) for c in range(ncols)]
    first = [(r, c) for r, c in cells if c > r % ncols]
    second = [(r, c) for r, c in cells if c <= r % ncols]
    fill = [r * ncols + c for r, c in first + second]
    # fill[k] = grid cell that receives the k-th plaintext character; cells beyond n stay empty
    cell_of = {cell: k for k, cell in enumerate(fill) if k < n}
    order = []
    for col in rank:
        for r in range(rows):
            k = cell_of.get(r * ncols + col)
            if k is not None:
                order.append(k)
    return order


def _grille_holes(n: int, key: str) -> list[tuple[int, int]]:
    """Choose one cell from every group of four cells that a quarter-turn carries onto each other. The key
    (any length) is stretched with SHA-256 so the same key always gives the same grille."""
    if n < 2 or n % 2:
        raise CipherError("The grille size must be an even number of at least 2")
    half = n // 2
    stream = b""
    counter = 0
    while len(stream) * 8 < half * half * 2:
        stream += hashlib.sha256(f"grille:{counter}:{key}".encode()).digest()
        counter += 1
    bits = int.from_bytes(stream, "big")
    holes = []
    for r in range(half):
        for c in range(half):
            turn = bits & 3
            bits >>= 2
            rr, cc = r, c
            for _ in range(turn):
                rr, cc = cc, n - 1 - rr
            holes.append((rr, cc))
    return holes


def grille(text: str, key: str, op: str, size: int = 0) -> tuple[str, str]:
    """Rotating (Fleissner/Cardan) grille. Returns (result, picture of the grille)."""
    _direction(op)
    data = _prep(text, False)
    n = size
    if n <= 0:
        n = max(2, math.ceil(math.sqrt(max(len(data), 1))))
        n += n % 2
    holes = _grille_holes(n, key)
    block = n * n
    picture = ["".join("#" if (r, c) in set(holes) else "." for c in range(n)) for r in range(n)]
    if op == "encrypt":
        data += "X" * (-len(data) % block)
    elif len(data) % block:
        raise CipherError(f"Grille ciphertext length must be a multiple of {block} for a {n}x{n} grille")
    out = []
    for start in range(0, len(data), block):
        chunk = data[start:start + block]
        grid = [""] * block
        order = []
        for _ in range(4):
            order.extend(sorted(r * n + c for r, c in holes))
            holes = [(c, n - 1 - r) for r, c in holes]
        if op == "encrypt":
            for k, cell in enumerate(order):
                grid[cell] = chunk[k]
            out.append("".join(grid))
        else:
            out.append("".join(chunk[cell] for cell in order))
    return "".join(out), "\n".join(picture)


# ------------------------------------------------------- public transposition API
def rail_fence(text: str, rails: int, op: str, offset: int = 0, keep_all: bool = True) -> str:
    data = _prep(text, keep_all)
    return apply_order(data, rail_order(len(data), rails, offset), op)


def columnar(text: str, key: str, op: str, keep_all: bool = False) -> str:
    data = _prep(text, keep_all)
    return apply_order(data, columnar_order(len(data), key), op)


def double_columnar(text: str, key1: str, key2: str, op: str, keep_all: bool = False) -> str:
    data = _prep(text, keep_all)
    if op == "encrypt":
        return apply_order(apply_order(data, columnar_order(len(data), key1), op), columnar_order(len(data), key2), op)
    _direction(op)
    return apply_order(apply_order(data, columnar_order(len(data), key2), op), columnar_order(len(data), key1), op)


def route(text: str, cols: int, route_name: str, op: str) -> str:
    data = _prep(text, False)
    if op == "encrypt":
        data = _grid_text(data, cols)
    elif len(data) % cols:
        raise CipherError(f"Route ciphertext length must be a multiple of {cols}")
    rows = len(data) // cols
    return apply_order(data, route_order(rows, cols, route_name), op) if data else ""


def myszkowski(text: str, key: str, op: str, keep_all: bool = False) -> str:
    data = _prep(text, keep_all)
    return apply_order(data, myszkowski_order(len(data), key), op)


def scytale(text: str, turns: int, op: str, keep_all: bool = True) -> str:
    """Letters are written along the rod (`turns` letters per wrap) and read off the strip, i.e. down the columns."""
    if turns < 1:
        raise CipherError("The rod must hold at least 1 letter per turn")
    data = _prep(text, keep_all)
    order = [i for col in range(turns) for i in range(col, len(data), turns)]
    return apply_order(data, order, op)


def disrupted(text: str, key: str, op: str, keep_all: bool = False) -> str:
    data = _prep(text, keep_all)
    return apply_order(data, disrupted_order(len(data), key), op)


# ------------------------------------------------------------- fractionating
def _fraction_square(key: str, size: int) -> str:
    if size == 5:
        return square(key)
    return keyed_alphabet(key.upper(), UP + "0123456789")


def fractionate(text: str, key: str, transposition_key: str, op: str, coords: str) -> str:
    """ADFGX (5x5) and ADFGVX (6x6): each letter becomes two coordinate letters, then a keyed columnar
    transposition scrambles the coordinate stream."""
    size = len(coords)
    sq = _fraction_square(key, size)
    _direction(op)
    if op == "encrypt":
        data = text.upper().replace("J", "I") if size == 5 else text.upper()
        data = "".join(c for c in data if c in sq)
        frac = "".join(coords[sq.index(c) // size] + coords[sq.index(c) % size] for c in data)
        return columnar(frac, transposition_key, "encrypt")
    data = "".join(c for c in text.upper() if c in coords)
    frac = columnar(data, transposition_key, "decrypt")
    if len(frac) % 2:
        raise CipherError("Ciphertext has an odd number of coordinate letters, so it cannot be decoded")
    return "".join(sq[coords.index(frac[i]) * size + coords.index(frac[i + 1])] for i in range(0, len(frac), 2))


def adfgx(text: str, key: str, transposition_key: str, op: str) -> str:
    return fractionate(text, key, transposition_key, op, "ADFGX")


def adfgvx(text: str, key: str, transposition_key: str, op: str) -> str:
    return fractionate(text, key, transposition_key, op, "ADFGVX")


def _digits_from(key: str, label: str, count: int) -> list[int]:
    out: list[int] = []
    counter = 0
    while len(out) < count:
        for byte in hashlib.sha256(f"{label}:{counter}:{key}".encode()).digest():
            out.append(byte % 10)
        counter += 1
    return out[:count]


def _permutation(key: str, label: str, size: int) -> list[int]:
    items = list(range(size))
    random.Random(hashlib.sha256(f"{label}:{key}".encode()).digest()).shuffle(items)  # nosec B311
    return items


def vic(text: str, key: str, op: str) -> str:
    """Educational VIC-style cipher: straddling checkerboard -> chain addition -> double transposition.
    Everything is derived from one key of any length. This follows the structure of the historical cipher,
    it is NOT a faithful copy of the Soviet procedure."""
    _direction(op)
    perm = _permutation(key, "vic-board", 10)
    gaps = perm[8:]
    singles = "ESTONAIR"
    singles_map = {singles[i]: str(perm[i]) for i in range(8)}
    rest = [c for c in UP if c not in singles] + list("./")
    row_symbol = [str(g) for g in gaps]
    two_map = {rest[i]: row_symbol[i // 10] + str(perm[i % 10]) for i in range(len(rest))}
    reverse_two = {v: k for k, v in two_map.items()}
    reverse_one = {v: k for k, v in singles_map.items()}
    t1 = "".join(chr(65 + d) for d in _digits_from(key, "vic-t1", 7))
    t2 = "".join(chr(65 + d) for d in _digits_from(key, "vic-t2", 11))
    if op == "encrypt":
        data = letters_only(text)
        digits = "".join(singles_map.get(c) or two_map[c] for c in data)
        stream = _digits_from(key, "vic-chain", len(digits))
        added = "".join(str((int(d) + s) % 10) for d, s in zip(digits, stream, strict=True))
        return double_columnar(added, t1, t2, "encrypt", keep_all=True)
    data = "".join(c for c in text if c.isdigit())
    added = double_columnar(data, t1, t2, "decrypt", keep_all=True)
    stream = _digits_from(key, "vic-chain", len(added))
    digits = "".join(str((int(d) - s) % 10) for d, s in zip(added, stream, strict=True))
    out, i = [], 0
    while i < len(digits):
        if digits[i] in reverse_one:
            out.append(reverse_one[digits[i]]); i += 1
        elif digits[i:i + 2] in reverse_two:
            out.append(reverse_two[digits[i:i + 2]]); i += 2
        else:
            raise CipherError("The digits do not decode with this key")
    return "".join(out)


# ----------------------------------------------------------------- historical
def vernam(data: bytes, key: bytes, op: str) -> bytes:
    """Vernam / XOR stream. With a truly random key as long as the message it is a one-time pad."""
    _direction(op)
    if len(key) < len(data):
        raise CipherError(f"The Vernam key must be at least as long as the message ({len(data)} bytes); yours has {len(key)}")
    return bytes(a ^ b for a, b in zip(data, key, strict=False))


def nihilist(text: str, key: str, keyword: str, op: str) -> str:
    sq = square(keyword)
    ks = [c for c in key.upper().replace("J", "I") if c in sq]
    if not ks:
        raise CipherError("The key must contain letters")

    def num(c: str) -> int:
        i = sq.index(c)
        return (i // 5 + 1) * 10 + (i % 5 + 1)
    _direction(op)
    if op == "encrypt":
        data = letters_only(text, merge_j=True)
        return " ".join(str(num(c) + num(ks[i % len(ks)])) for i, c in enumerate(data))
    out = []
    lookup = {num(c): c for c in sq}
    for i, tok in enumerate(text.replace(",", " ").split()):
        value = int(tok) - num(ks[i % len(ks)])
        if value not in lookup:
            raise CipherError("Those numbers do not decode with this key")
        out.append(lookup[value])
    return "".join(out)


_ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split()
_TENS = "_ _ twenty thirty forty fifty sixty seventy eighty ninety".split()
_SCALES = ["", "thousand", "million", "billion", "trillion", "quadrillion", "quintillion", "sextillion", "septillion",
           "octillion", "nonillion", "decillion"]


def number_words(digits: str) -> str:
    """English words for a number of up to 36 digits; longer numbers are spelled digit by digit."""
    digits = digits.lstrip("0") or "0"
    if len(digits) > 36:
        return " ".join(_ONES[int(d)] for d in digits)

    def below_thousand(n: int) -> str:
        parts = []
        if n >= 100:
            parts.append(_ONES[n // 100] + " hundred"); n %= 100
        if n >= 20:
            parts.append(_TENS[n // 10] + ("" if n % 10 == 0 else " " + _ONES[n % 10]))
        elif n or not parts:
            parts.append(_ONES[n])
        return " ".join(parts)
    groups = []
    while digits:
        groups.append(int(digits[-3:])); digits = digits[:-3]
    words = []
    for i in range(len(groups) - 1, -1, -1):
        if groups[i]:
            words.append(below_thousand(groups[i]) + (" " + _SCALES[i] if i else ""))
    return " ".join(words) or "zero"


def bazeries(text: str, number: str, op: str) -> str:
    """Bazeries cipher: the key is a number (any size). Its English spelling builds a keyed 5x5 square read
    down the columns, and its digits give the lengths of the groups whose letters are reversed first."""
    digits = "".join(c for c in number if c.isdigit())
    if not digits or set(digits) == {"0"}:
        raise CipherError("The key must be a positive whole number")
    sq = keyed_alphabet(number_words(digits).replace("j", "i"), UP_NO_J)
    cipher_alphabet = "".join(sq[c + 5 * r] for c in range(5) for r in range(5))
    lengths = [int(d) for d in digits if d != "0"]
    _direction(op)
    data = letters_only(text, merge_j=True)

    def reverse_groups(s: str) -> str:
        out, i, k = [], 0, 0
        while i < len(s):
            size = lengths[k % len(lengths)]
            out.append(s[i:i + size][::-1]); i += size; k += 1
        return "".join(out)
    if op == "encrypt":
        return "".join(cipher_alphabet[UP_NO_J.index(c)] for c in reverse_groups(data))
    return reverse_groups("".join(UP_NO_J[cipher_alphabet.index(c)] for c in data))


def chaocipher(text: str, left: str, right: str, op: str) -> str:
    """Byrne's Chaocipher. `left` holds the ciphertext alphabet and `right` the plaintext alphabet."""
    left, right = left.upper().replace(" ", ""), right.upper().replace(" ", "")
    for name, alpha in (("left", left), ("right", right)):
        if len(alpha) != 26 or set(alpha) != set(UP):
            raise CipherError(f"The {name} alphabet must be a permutation of A-Z")
    _direction(op)
    L, R = list(left), list(right)
    out = []
    for ch in letters_only(text):
        if op == "encrypt":
            i = R.index(ch); c = L[i]; p = ch
        else:
            i = L.index(ch); p = R[i]; c = ch
        out.append(c if op == "encrypt" else p)
        k = L.index(c); L = L[k:] + L[:k]
        L.insert(13, L.pop(1))
        k = R.index(p); R = R[k:] + R[:k]
        R = R[1:] + R[:1]
        R.insert(13, R.pop(2))
    return "".join(out)


def jefferson(text: str, key: str, op: str, offset: int = 1) -> str:
    """Jefferson wheel cipher: 36 disks, each with its own scrambled alphabet, are put on the axle in the
    order the key dictates. Messages go in blocks of up to 36 letters; the ciphertext is the row `offset`
    places away from the plaintext row (1-25)."""
    if not 1 <= offset <= 25:
        raise CipherError("The row offset must be between 1 and 25")
    disks = ["".join(random.Random(hashlib.sha256(f"disk:{i}:{key}".encode()).digest()).sample(UP, 26)) for i in range(36)]  # nosec B311
    axle = _permutation(key, "jefferson-order", 36)
    data = letters_only(text)
    _direction(op)
    sign = 1 if op == "encrypt" else -1
    out = []
    for start in range(0, len(data), 36):
        for j, ch in enumerate(data[start:start + 36]):
            disk = disks[axle[j]]
            out.append(disk[(disk.index(ch) + sign * offset) % 26])
    return "".join(out)


# ---------------------------------------------------------------------- enigma
_ROTORS = {
    "I": ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q"), "II": ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
    "III": ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V"), "IV": ("ESOVPZJAYQUIRHXLNFTGKDCMWB", "J"),
    "V": ("VZBRGITYUPSDNHLXAWMJQOFECK", "Z"), "VI": ("JPGVOUMFYQBENHZRDKASXLICTW", "ZM"),
    "VII": ("NZJHGRCXMYSWBOUFAIVLPEKQDT", "ZM"), "VIII": ("FKQHTLXOCBJSPDZRAMEWNIUYGV", "ZM"),
}
_REFLECTORS = {"B": "YRUHQSLDPXNGOKMIEBFZCWVJAT", "C": "FVPJIAOYEDRZXWGCTKUQSBNMHL"}


def enigma(text: str, rotors: str = "I II III", reflector: str = "B", positions: str = "AAA",
           rings: str = "AAA", plugboard: str = "") -> str:
    """Wehrmacht Enigma I / M3 (rotors I-VIII, reflectors B and C, plugboard). Enigma is reciprocal, so the
    same settings encrypt and decrypt."""
    names = rotors.upper().replace(",", " ").split()
    if len(names) != 3 or any(n not in _ROTORS for n in names) or len(set(names)) != 3:
        raise CipherError("Choose three different rotors from I, II, III, IV, V, VI, VII, VIII")
    if reflector.upper() not in _REFLECTORS:
        raise CipherError("The reflector must be B or C")
    pos = [ord(c) - 65 for c in positions.upper() if c in UP]
    ring = [ord(c) - 65 for c in rings.upper() if c in UP]
    if len(pos) != 3 or len(ring) != 3:
        raise CipherError("Give exactly three letters for the start positions and for the ring settings")
    swap = {c: c for c in UP}
    seen: set[str] = set()
    for pair in plugboard.upper().replace(",", " ").split():
        if len(pair) != 2 or not pair.isalpha() or pair[0] == pair[1] or seen & set(pair):
            raise CipherError("Plugboard pairs must be two different letters, with each letter used once (e.g. AB CD)")
        seen |= set(pair)
        swap[pair[0]], swap[pair[1]] = pair[1], pair[0]
    wiring = [[ord(c) - 65 for c in _ROTORS[n][0]] for n in names]
    inverse = [[w.index(i) for i in range(26)] for w in wiring]
    notches = [{ord(c) - 65 for c in _ROTORS[n][1]} for n in names]
    refl = [ord(c) - 65 for c in _REFLECTORS[reflector.upper()]]
    left, mid, right = 0, 1, 2

    def through(table: list[int], i: int, signal: int) -> int:
        return (table[(signal + pos[i] - ring[i]) % 26] - pos[i] + ring[i]) % 26
    out = []
    for ch in text.upper():
        if ch not in UP:
            out.append(ch)
            continue
        if pos[mid] in notches[mid]:
            pos[left] = (pos[left] + 1) % 26; pos[mid] = (pos[mid] + 1) % 26
        elif pos[right] in notches[right]:
            pos[mid] = (pos[mid] + 1) % 26
        pos[right] = (pos[right] + 1) % 26
        s = ord(swap[ch]) - 65
        for i in (right, mid, left):
            s = through(wiring[i], i, s)
        s = refl[s]
        for i in (left, mid, right):
            s = through(inverse[i], i, s)
        out.append(swap[UP[s]])
    return "".join(out)


def random_key_letters(n: int) -> str:
    return "".join(secrets.choice(UP) for _ in range(n))


__all__ = [name for name in dir() if not name.startswith("_")] + ["int_mod"]
