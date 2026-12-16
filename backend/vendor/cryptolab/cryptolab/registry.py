"""Catalog of every Cryptography Lab technique. Each entry describes its inputs (so the web page can build a form)
and how to run it. The 80 numbered practicals map onto entries through `numbers`.

Key sizes are unlimited wherever the mathematics allows: text keys of any length, numeric keys of any number of digits,
Hill matrices of any n x n (up to 64 x 64 on the web), passphrases of any length. Algorithms with fixed key sizes
(AES, DES, 3DES, Twofish) derive their key from an unlimited passphrase. Compute-bound settings have honest ceilings,
which are shown in each parameter's help text.
"""
from __future__ import annotations

import math
from collections.abc import Callable
from typing import Any

from . import experiments as X
from . import modern as M
from . import network as N
from . import substitution as S
from . import transposition as T
from .modern import CipherError, out

MAX_FIELD = 8 * 1024 * 1024
TEXT_LIMIT = 1_000_000


def P(name: str, label: str, kind: str = "text", default: Any = "", options: list[str] | None = None, help: str = "",
      required: bool = True, maxlen: int = TEXT_LIMIT, accept: str = "") -> dict[str, Any]:
    d: dict[str, Any] = {"name": name, "label": label, "type": kind, "default": default, "help": help, "required": required}
    if options:
        d["options"] = options
    if kind == "file":
        d["accept"] = accept
        d["maxlen"] = MAX_FIELD
    else:
        d["maxlen"] = maxlen
    return d


OP = P("op", "Operation", "select", "encrypt", ["encrypt", "decrypt"])
TEXT = P("text", "Text", "textarea", "", help="Any length (up to 1 MB).")
ENTRIES: list[dict[str, Any]] = []


def add(id: str, group: str, title: str, summary: str, params: list[dict[str, Any]], run: Callable[[dict[str, Any]], dict],
        numbers: list[int] | None = None, tags: str = "", level: str = "") -> None:
    ENTRIES.append({"id": id, "group": group, "title": title, "summary": summary, "params": params, "numbers": numbers or [],
                    "tags": tags, "level": level, "run": run})


def _txt(summary: str, result: str, **fields: Any) -> dict:
    return out(summary, result, fields)


def _cl(label: str, fn: Callable[[dict[str, Any]], str], notes: list[str] | None = None) -> Callable[[dict[str, Any]], dict]:
    def run(p: dict[str, Any]) -> dict:
        res = fn(p)
        r = out(f"{label}: {p.get('op', 'encrypt')}ion complete" if "op" in p else f"{label} complete", res,
                {"Key length": len(str(p.get("key", p.get("shift", p.get("a", ""))))), "Input characters": len(p.get("text", ""))}, notes or [])
        return r
    return run


G_MONO, G_POLY, G_POLYG = "Substitution: monoalphabetic", "Substitution: polyalphabetic", "Substitution: polygraphic"
G_TRANS, G_FRAC, G_OTHER = "Transposition", "Fractionating and combined", "Other classical"
G_SYM, G_ASYM, G_HASH = "Symmetric encryption", "Asymmetric encryption", "Hashing and password hashing"
G_SIG, G_KEY, G_NET, G_EXP = "Signatures, MAC and certificates", "Key management", "Network and practical demos", "Experiments"
STREAM = "Letters are shifted; case and punctuation are kept."
BLOCKY = "Output is uppercase letters only; padding letters (X) may remain after decryption."

# ------------------------------------------------------------------ monoalphabetic
add("additive", G_MONO, "Additive (Caesar)", "Shift every letter by k. The shift can be any whole number of any size (reduced mod 26).",
    [TEXT, P("shift", "Shift (any size)", "text", "3", help="Whole number; negative allowed; any number of digits."), OP],
    _cl("Caesar", lambda p: S.additive(p["text"], p["shift"], p["op"]), [STREAM]), tags="caesar shift rot13")
add("multiplicative", G_MONO, "Multiplicative", "Multiply the letter number by a (a must be coprime with 26).",
    [TEXT, P("a", "Multiplier a (any size)", "text", "7", help="Odd and not a multiple of 13, after reduction mod 26."), OP],
    _cl("Multiplicative", lambda p: S.multiplicative(p["text"], p["a"], p["op"]), [STREAM]))
add("affine", G_MONO, "Affine", "E(x) = a·x + b mod 26.",
    [TEXT, P("a", "a (any size)", "text", "5"), P("b", "b (any size)", "text", "8"), OP],
    _cl("Affine", lambda p: S.affine(p["text"], p["a"], p["b"], p["op"]), [STREAM]))
add("monoalphabetic", G_MONO, "General monoalphabetic", "Any permutation of the 26 letters is the key (26! ≈ 4×10^26 keys).",
    [TEXT, P("alphabet", "Cipher alphabet (26 letters)", "text", "QWERTYUIOPASDFGHJKLZXCVBNM", maxlen=60), OP],
    _cl("Monoalphabetic", lambda p: S.monoalphabetic(p["text"], p["alphabet"], p["op"]), [STREAM]))
add("keyword", G_MONO, "Keyword substitution", "The key word (any length) starts the cipher alphabet; unused letters follow.",
    [TEXT, P("keyword", "Keyword (any length)", "text", "CYBERSHIELD"), OP],
    _cl("Keyword", lambda p: S.keyword_cipher(p["text"], p["keyword"], p["op"]), [STREAM]))


def _hom(p: dict[str, Any]) -> dict:
    res = S.homophonic(p["text"], p["key"], p["op"], bool(p.get("deterministic")))
    return out("Homophonic substitution complete", res, {"Key length": len(p["key"])},
               ["Frequent letters (E, T, A...) get several two-digit symbols, so letter counts are flattened. Encryption is random unless 'repeatable' is ticked."])


add("homophonic", G_MONO, "Homophonic", "Each letter has several two-digit code numbers (more for common letters). The key is any text.",
    [TEXT, P("key", "Key (any length)", "text", "cyber"), OP, P("deterministic", "Repeatable (not random)", "checkbox", False, required=False)], _hom)


def _randsub(p: dict[str, Any]) -> dict:
    alpha = p.get("alphabet", "").strip()
    if p["op"] == "encrypt" and not alpha:
        alpha = S.random_permutation_key(p.get("seed", ""))
    elif not alpha:
        raise CipherError("Decryption needs the cipher alphabet that was used")
    res = S.monoalphabetic(p["text"], alpha, p["op"])
    return out("Random substitution complete", res, {"Cipher alphabet (keep it!)": alpha},
               ["The key is a random permutation of the alphabet. Leave 'Cipher alphabet' empty to generate one."])


add("random-substitution", G_MONO, "Random substitution", "A freshly generated random alphabet (or from a seed of any length).",
    [TEXT, P("alphabet", "Cipher alphabet (blank = generate)", "text", "", required=False, maxlen=60),
     P("seed", "Seed for the generator (optional, any length)", "text", "", required=False), OP], _randsub)

# ------------------------------------------------------------------ polyalphabetic
KEYP = P("key", "Key (any length)", "text", "LEMON")
add("vigenere", G_POLY, "Vigenère", "Repeating-key shift cipher. The key can be as long as the message.",
    [TEXT, KEYP, OP], _cl("Vigenère", lambda p: S.vigenere(p["text"], p["key"], p["op"]), [STREAM]))
add("autokey", G_POLY, "Autokey", "The key is followed by the plaintext itself.",
    [TEXT, KEYP, OP], _cl("Autokey", lambda p: S.autokey(p["text"], p["key"], p["op"]), [STREAM]))
add("beaufort", G_POLY, "Beaufort", "Reciprocal variant of Vigenère: C = K - P.",
    [TEXT, KEYP, P("op", "Operation", "select", "encrypt", ["encrypt", "decrypt"], help="Beaufort is reciprocal: both do the same thing.")],
    _cl("Beaufort", lambda p: S.beaufort(p["text"], p["key"], p["op"]), [STREAM]))
add("running-key", G_POLY, "Running key", "The key is a long passage (for example a book paragraph) used once.",
    [TEXT, P("key", "Running key text (as long as the message)", "textarea", "", help="Needs at least as many letters as the message."), OP],
    _cl("Running key", lambda p: S.running_key(p["text"], p["key"], p["op"]), [STREAM]))


def _otp(p: dict[str, Any]) -> dict:
    res, pad = S.one_time_pad(p["text"], p.get("pad", ""), p["op"])
    return out("One-time pad complete", res, {"Pad used (keep secret, never reuse)": pad},
               ["Perfect secrecy needs a truly random pad as long as the message, used once. Leave the pad blank to generate it."])


add("otp", G_POLY, "One-Time Pad", "Random pad as long as the message (generated for you if blank).",
    [TEXT, P("pad", "Pad (blank = generate)", "textarea", "", required=False), OP], _otp)
add("gronsfeld", G_POLY, "Gronsfeld", "Vigenère with a numeric key (digits 0-9, any number of digits).",
    [TEXT, P("digits", "Numeric key (any length)", "text", "31415926535"), OP],
    _cl("Gronsfeld", lambda p: S.gronsfeld(p["text"], p["digits"], p["op"]), [STREAM]))
add("trithemius", G_POLY, "Trithemius", "Progressive key: shift increases by one for every letter. No key needed.",
    [TEXT, P("start", "Start shift (any size)", "text", "0"), OP],
    _cl("Trithemius", lambda p: S.trithemius(p["text"], p["op"], p["start"]), [STREAM]))
add("porta", G_POLY, "Porta", "Reciprocal cipher with 13 alphabets chosen by the key.",
    [TEXT, KEYP, OP], _cl("Porta", lambda p: S.porta(p["text"], p["key"], p["op"]), [STREAM]))
add("alberti", G_POLY, "Alberti disc", "Educational model of the Alberti cipher disc: the inner ring is re-indexed every n letters.",
    [TEXT, P("key", "Index letters (any length)", "text", "LEMON"), P("mixed_keyword", "Mixed alphabet keyword (optional)", "text", "", required=False),
     P("interval", "Turn the disc every n letters", "number", 5), OP],
    _cl("Alberti", lambda p: S.alberti(p["text"], p["key"], p["op"], p.get("mixed_keyword", ""), int(p["interval"])), [STREAM]), level="educational variant")

# ------------------------------------------------------------------ polygraphic
add("playfair", G_POLYG, "Playfair", "5×5 square, encrypts pairs of letters (I = J).",
    [TEXT, P("key", "Keyword (any length)", "text", "PLAYFAIR EXAMPLE"), OP],
    _cl("Playfair", lambda p: S.playfair(p["text"], p["key"], p["op"]), [BLOCKY]))


def _hill(p: dict[str, Any]) -> dict:
    n = S._matrix_from_key(p["key"])
    if len(n) > 64:
        raise CipherError("The web lab accepts Hill matrices up to 64 × 64")
    res = S.hill(p["text"], p["key"], p["op"])
    return out("Hill cipher complete", res, {"Matrix size": f"{len(n)} × {len(n)}", "Block length": len(n)}, [BLOCKY,
               "The key is any n×n matrix: type n² letters (for example GYBNQKURP) or n² numbers separated by spaces. It must be invertible mod 26."])


add("hill", G_POLYG, "Hill", "Matrix cipher on blocks of n letters. Any n×n key (up to 64×64 here).",
    [TEXT, P("key", "Matrix key: n² letters or numbers", "text", "GYBNQKURP", maxlen=40000), OP], _hill)
add("four-square", G_POLYG, "Four-Square", "Two keyed squares plus two plain squares, digraph substitution.",
    [TEXT, P("key1", "Key 1 (any length)", "text", "EXAMPLE"), P("key2", "Key 2 (any length)", "text", "KEYWORD"), OP],
    _cl("Four-Square", lambda p: S.four_square(p["text"], p["key1"], p["key2"], p["op"]), [BLOCKY]))
add("two-square", G_POLYG, "Two-Square (double Playfair)", "Two keyed squares side by side.",
    [TEXT, P("key1", "Key 1 (any length)", "text", "EXAMPLE"), P("key2", "Key 2 (any length)", "text", "KEYWORD"), OP],
    _cl("Two-Square", lambda p: S.two_square(p["text"], p["key1"], p["key2"], p["op"]), [BLOCKY]))
add("bifid", G_POLYG, "Bifid", "Polybius square plus fractionation. Period 0 means the whole message.",
    [TEXT, P("key", "Square keyword (any length)", "text", "BGWKZQPNDSIOAXEFCLUMTHYVR"), P("period", "Period (0 = whole message)", "number", 0), OP],
    _cl("Bifid", lambda p: S.bifid(p["text"], p["key"], p["op"], int(p["period"])), [BLOCKY]), tags="fractionating")
add("trifid", G_POLYG, "Trifid", "3×3×3 cube fractionation. Period 0 means the whole message.",
    [TEXT, P("key", "Cube keyword (any length)", "text", "FELIXMARIEDELASTELLE"), P("period", "Period (0 = whole message)", "number", 0), OP],
    _cl("Trifid", lambda p: S.trifid(p["text"], p["key"], p["op"], int(p["period"])), [BLOCKY]), tags="fractionating")

# ------------------------------------------------------------------ transposition
add("rail-fence", G_TRANS, "Rail Fence", "Write the text in a zig-zag over any number of rails.",
    [TEXT, P("rails", "Rails (any number)", "number", 3), P("offset", "Start offset", "number", 0, required=False), OP,
     P("keep_all", "Keep spaces and punctuation", "checkbox", True, required=False)],
    _cl("Rail Fence", lambda p: T.rail_fence(p["text"], int(p["rails"]), p["op"], int(p.get("offset") or 0), bool(p.get("keep_all", True)))))
add("columnar", G_TRANS, "Simple columnar", "Write in rows, read columns in the order given by the key (any length).",
    [TEXT, P("key", "Key (any length)", "text", "ZEBRAS"), OP, P("keep_all", "Keep spaces and punctuation", "checkbox", False, required=False)],
    _cl("Columnar", lambda p: T.columnar(p["text"], p["key"], p["op"], bool(p.get("keep_all")))))
add("double-columnar", G_TRANS, "Double columnar", "Two columnar transpositions in a row with two keys.",
    [TEXT, P("key1", "Key 1 (any length)", "text", "ZEBRAS"), P("key2", "Key 2 (any length)", "text", "CIPHER"), OP,
     P("keep_all", "Keep spaces and punctuation", "checkbox", False, required=False)],
    _cl("Double columnar", lambda p: T.double_columnar(p["text"], p["key1"], p["key2"], p["op"], bool(p.get("keep_all")))))
add("route", G_TRANS, "Route", "Write into a grid with a chosen number of columns, then read along a route.",
    [TEXT, P("cols", "Columns (any number)", "number", 5), P("route_name", "Route", "select", "spiral-cw", ["spiral-cw", "spiral-ccw", "snake-vertical", "snake-horizontal", "column-up"]), OP],
    _cl("Route", lambda p: T.route(p["text"], int(p["cols"]), p["route_name"], p["op"])))
add("myszkowski", G_TRANS, "Myszkowski", "Columnar transposition where repeated key letters are read together.",
    [TEXT, P("key", "Key with repeated letters (any length)", "text", "TOMATO"), OP, P("keep_all", "Keep spaces and punctuation", "checkbox", False, required=False)],
    _cl("Myszkowski", lambda p: T.myszkowski(p["text"], p["key"], p["op"], bool(p.get("keep_all")))))
add("scytale", G_TRANS, "Scytale", "Text wrapped around a rod: the key is the number of turns (letters per turn).",
    [TEXT, P("turns", "Rod size / turns (any number)", "number", 4), OP, P("keep_all", "Keep spaces and punctuation", "checkbox", True, required=False)],
    _cl("Scytale", lambda p: T.scytale(p["text"], int(p["turns"]), p["op"], bool(p.get("keep_all", True)))))
add("disrupted", G_TRANS, "Disrupted transposition", "Columnar transposition with a staircase of blanks; educational model.",
    [TEXT, P("key", "Key (any length)", "text", "KEYWORD"), OP, P("keep_all", "Keep spaces and punctuation", "checkbox", False, required=False)],
    _cl("Disrupted", lambda p: T.disrupted(p["text"], p["key"], p["op"], bool(p.get("keep_all")))), level="educational variant")


def _grille(p: dict[str, Any]) -> dict:
    res, picture = T.grille(p["text"], p["key"], p["op"], int(p.get("size") or 0))
    return out("Cardan grille complete", res, {"Grille (# = hole)": "\n" + picture}, ["Rotating Fleissner grille; the key (any length) decides where the holes go. Educational model."])


add("grille", G_TRANS, "Grille (Cardan / Fleissner)", "A square mask with holes, turned four times.",
    [TEXT, P("key", "Key (any length)", "text", "SECRET"), P("size", "Grid size (0 = automatic)", "number", 0, required=False), OP], _grille, level="educational variant")

# ------------------------------------------------------------------ fractionating
SQK = P("key", "Square keyword (any length)", "text", "PHQGMEAYLNOFDXKRCVSZWBUTI")
TK = P("transposition_key", "Transposition key (any length)", "text", "GERMAN")
add("adfgx", G_FRAC, "ADFGX", "5×5 Polybius square with letters A D F G X, then a columnar transposition.",
    [TEXT, SQK, TK, OP], _cl("ADFGX", lambda p: T.adfgx(p["text"], p["key"], p["transposition_key"], p["op"]), ["Output uses only the letters A D F G X."]))
add("adfgvx", G_FRAC, "ADFGVX", "6×6 square (letters and digits) with A D F G V X, then a columnar transposition.",
    [TEXT, SQK, TK, OP], _cl("ADFGVX", lambda p: T.adfgvx(p["text"], p["key"], p["transposition_key"], p["op"]), ["Letters and digits are encrypted; other characters are dropped."]))
add("vic", G_FRAC, "VIC cipher", "Straddling checkerboard + chain addition + double transposition, all from one key of any length.",
    [TEXT, P("key", "Key (any length)", "text", "SNOWFALL"), OP], _cl("VIC", lambda p: T.vic(p["text"], p["key"], p["op"]),
    ["Follows the structure of the historical cipher; it is an educational version, not the exact Soviet procedure."]), level="educational variant")

# ------------------------------------------------------------------ other classical


def _vernam(p: dict[str, Any]) -> dict:
    enc = p["op"] == "encrypt"
    data = M.unhex(p["text"]) if not enc else M.data_bytes(p["text"], p.get("data_format", "text"))
    key = p.get("key", "")
    if not key and enc:
        kb = M.secrets.token_bytes(len(data))
        shown = kb.hex()
    elif not key:
        raise CipherError("Decryption needs the key that was used")
    else:
        kb = M.data_bytes(key, p.get("key_format", "text"))
        shown = key
    if len(kb) < len(data):
        raise CipherError(f"A Vernam key must be at least as long as the data: the data is {len(data)} bytes, the key {len(kb)}")
    res = T.vernam(data, kb, p["op"])
    return out("Vernam (XOR) complete", res.hex() if enc else res.decode("utf-8", "replace"),
               {"Key (keep secret, never reuse)": shown, "Data bytes": len(data)},
               ["XOR with a random key as long as the message and used once is unbreakable. Reusing the key lets an attacker XOR two ciphertexts and cancel the key."])


add("vernam", G_OTHER, "Vernam (XOR)", "Bitwise XOR with a key as long as the message (generated if blank).",
    [TEXT, P("data_format", "Input format when encrypting", "select", "text", ["text", "hex", "base64"], required=False),
     P("key", "Key (blank = generate random)", "textarea", "", required=False), P("key_format", "Key format", "select", "text", ["text", "hex", "base64"], required=False), OP], _vernam)
add("nihilist", G_OTHER, "Nihilist", "Polybius coordinates added to a repeating numeric key.",
    [TEXT, P("key", "Key (any length)", "text", "RUSSIAN"), P("keyword", "Square keyword (any length)", "text", "ZEBRAS"), OP],
    _cl("Nihilist", lambda p: T.nihilist(p["text"], p["key"], p["keyword"], p["op"])))
add("bazeries", G_OTHER, "Bazeries", "Key is a number of ANY size: its spelling builds the square, its digits give group sizes.",
    [TEXT, P("number", "Key number (any number of digits)", "text", "81257"), OP],
    _cl("Bazeries", lambda p: T.bazeries(p["text"], p["number"], p["op"])), level="educational variant")
add("chaocipher", G_OTHER, "Chaocipher", "Byrne's self-altering disc alphabets (left and right).",
    [TEXT, P("left", "Left alphabet (26 letters)", "text", "HXUCZVAMDSLKPEFJRIGTWOBNYQ", maxlen=60),
     P("right", "Right alphabet (26 letters)", "text", "PTLNBQDEOYSFAVZKGJRIHWXUMC", maxlen=60), OP],
    _cl("Chaocipher", lambda p: T.chaocipher(p["text"], p["left"], p["right"], p["op"]), [BLOCKY]))
add("jefferson", G_OTHER, "Jefferson disk", "36 disks put on an axle in the order the key gives.",
    [TEXT, P("key", "Key (any length)", "text", "CYBERSHIELD"), P("offset", "Row offset (1-25)", "number", 1), OP],
    _cl("Jefferson", lambda p: T.jefferson(p["text"], p["key"], p["op"], int(p["offset"])), [BLOCKY]), level="educational variant")
add("enigma", G_OTHER, "Enigma (M3)", "Wehrmacht Enigma with rotors I–VIII, reflectors B/C, ring settings and plugboard. The same settings encrypt and decrypt.",
    [TEXT, P("rotors", "Rotors (left to right)", "text", "I II III"), P("reflector", "Reflector", "select", "B", ["B", "C"]),
     P("positions", "Start positions", "text", "AAA", maxlen=3), P("rings", "Ring settings", "text", "AAA", maxlen=3),
     P("plugboard", "Plugboard pairs", "text", "", required=False, maxlen=60, help="Example: AB CD EF")],
    lambda p: out("Enigma complete", T.enigma(p["text"], p["rotors"], p["reflector"], p["positions"], p["rings"], p.get("plugboard", "")),
                  {"Settings": f"rotors {p['rotors']}, reflector {p['reflector']}, start {p['positions']}, rings {p['rings']}, plugboard {p.get('plugboard') or '(none)'}"},
                  ["Enigma is reciprocal: run the ciphertext through the same settings to read it back. Output is uppercase letters."]))

# ------------------------------------------------------------------ symmetric (21-30)
KFMT = P("key_format", "Key is a", "select", "passphrase", ["passphrase", "hex", "base64"],
         help="A passphrase can be ANY length: the lab turns it into the exact key size with PBKDF2 and stores the salt in the token.")
SECRET = P("secret", "Passphrase or key (any length)", "textarea", "correct horse battery staple", maxlen=TEXT_LIMIT)
DATA = P("data", "Text to encrypt, or the full cs1: token to decrypt", "textarea", "")
ITER = P("iterations", "PBKDF2 iterations", "number", 200000, help=f"1 to {M.MAX_ITERATIONS:,}", required=False)
MODES = ["cbc", "ecb", "cfb", "ofb", "ctr", "gcm"]


def _sym_run(fixed: dict[str, Any]) -> Callable[[dict[str, Any]], dict]:
    def run(p: dict[str, Any]) -> dict:
        q = {**p, **fixed}
        return M.symmetric(q["cipher"], q.get("mode", "cbc"), q["op"], q["secret"], q["data"], q.get("key_format", "passphrase"),
                           int(q.get("key_bits", 128)), q.get("data_format", "text"), int(q.get("iterations") or 200000))
    return run


def sym(number: int, id: str, title: str, cipher: str, bits: list[int], modes: list[str], fixed_bits: int | None = None, summary: str = "") -> None:
    params = [P("op", "Operation", "select", "encrypt", ["encrypt", "decrypt"]), P("mode", "Mode", "select", modes[0], modes), SECRET, KFMT]
    if fixed_bits is None:
        params.insert(2, P("key_bits", "Key size (bits)", "select", str(bits[0]), [str(b) for b in bits]))
    params += [P("data_format", "Input format when encrypting", "select", "text", ["text", "hex", "base64"], required=False), DATA, ITER]
    add(id, G_SYM, title, summary, params, _sym_run({"cipher": cipher, **({"key_bits": fixed_bits} if fixed_bits else {})}), numbers=[number])


ALLM = ["cbc", "ecb", "cfb", "ofb", "ctr"]
sym(21, "des", "DES", "des", [64], ALLM, 64, "56-bit effective key: broken by brute force, kept for study.")
sym(22, "3des", "Triple DES (3DES)", "3des", [128, 192], ALLM, None, "Two-key (128) or three-key (192-bit) EDE. Legacy: retired by NIST.")
sym(23, "aes", "AES", "aes", [128, 192, 256], MODES, None, "The modern standard. Choose any key size and mode, including authenticated GCM.")
sym(24, "aes-128", "AES-128", "aes", [128], MODES, 128, "AES with a 128-bit key.")
sym(25, "aes-192", "AES-192", "aes", [192], MODES, 192, "AES with a 192-bit key.")
sym(26, "aes-256", "AES-256", "aes", [256], MODES, 256, "AES with a 256-bit key.")
add("blowfish", G_SYM, "Blowfish", "Variable key 32 to 448 bits (4 to 56 bytes); 64-bit block.",
    [P("op", "Operation", "select", "encrypt", ["encrypt", "decrypt"]), P("mode", "Mode", "select", "cbc", ALLM),
     P("key_bits", "Key size (bits, 32-448, multiple of 8)", "number", 128), SECRET, KFMT, DATA, ITER], _sym_run({"cipher": "blowfish"}), numbers=[27])
sym(28, "twofish", "Twofish", "twofish", [128, 192, 256], ALLM, None, "AES finalist; implemented here in pure Python and checked against the official test vectors.")


def _rc4(p: dict[str, Any]) -> dict:
    return M.rc4_demo(p["key"], p["data"], p["op"], p.get("key_format", "text"))


add("rc4", G_SYM, "RC4", "Stream cipher with a key of ANY length (broken; shown for study).",
    [P("op", "Operation", "select", "encrypt", ["encrypt", "decrypt"]), P("key", "Key (any length)", "textarea", "Key"),
     P("key_format", "Key format", "select", "text", ["text", "hex", "base64"], required=False), P("data", "Text (or hex ciphertext to decrypt)", "textarea", "Plaintext")], _rc4, numbers=[29])
add("modes", G_SYM, "Modes of operation: ECB, CBC, CFB, OFB, CTR (and GCM)", "Pick any block cipher and any mode; GCM adds authentication.",
    [P("op", "Operation", "select", "encrypt", ["encrypt", "decrypt"]), P("cipher", "Cipher", "select", "aes", ["aes", "des", "3des", "blowfish", "twofish"]),
     P("mode", "Mode", "select", "cbc", MODES, help="GCM works with AES only."), P("key_bits", "Key size (bits)", "number", 128,
       help="AES 128/192/256, DES 64, 3DES 128/192, Blowfish 32-448, Twofish 128/192/256."), SECRET, KFMT, DATA, ITER],
    lambda p: M.symmetric(p["cipher"], p["mode"], p["op"], p["secret"], p["data"], p.get("key_format", "passphrase"), int(p["key_bits"]), "text", int(p.get("iterations") or 200000)),
    numbers=[30], tags="ecb cbc cfb ofb ctr gcm")

# ------------------------------------------------------------------ asymmetric (31-38)
PEM_BITS = P("bits", "RSA key size (bits)", "number", 2048, help="1024 to 8192 (larger keys take seconds to minutes to generate).")
add("rsa-keygen", G_ASYM, "RSA key generation", "Generate an RSA key pair and see p, q, n and d.",
    [PEM_BITS, P("passphrase", "Passphrase to protect the private key (any length, optional)", "text", "", required=False)],
    lambda p: M.keygen_run("rsa", int(p["bits"]), "", p.get("passphrase", "")), numbers=[31])


def _rsa_crypt(p: dict[str, Any]) -> dict:
    if p["op"] == "encrypt":
        return M.rsa_encrypt(p["public_pem"], p["message"])
    return M.rsa_decrypt(p["private_pem"], p["message"], p.get("passphrase", ""))


add("rsa-crypt", G_ASYM, "RSA encryption and decryption", "RSA-OAEP (SHA-256). Long messages use a hybrid envelope automatically.",
    [P("op", "Operation", "select", "encrypt", ["encrypt", "decrypt"]), P("message", "Message (or token to decrypt)", "textarea", ""),
     P("public_pem", "Public key PEM (for encrypt)", "textarea", "", required=False), P("private_pem", "Private key PEM (for decrypt)", "textarea", "", required=False),
     P("passphrase", "Private key passphrase", "text", "", required=False)], _rsa_crypt, numbers=[32, 33])


def _textbook(p: dict[str, Any]) -> dict:
    return M.rsa_textbook(p.get("p", ""), p.get("q", ""), p.get("e", ""), p["message"], int(p.get("generate_bits") or 0))


add("rsa-textbook", G_ASYM, "RSA worked example (any size of numbers)", "Do the maths by hand: choose primes p and q of any size, or have them generated.",
    [P("p", "Prime p (decimal or 0x hex; blank = generate)", "text", "61", required=False, maxlen=4000), P("q", "Prime q", "text", "53", required=False, maxlen=4000),
     P("e", "Public exponent e (blank = 65537)", "text", "17", required=False), P("message", "Message (a number, or text)", "text", "65"),
     P("generate_bits", "Generate primes of this many bits (0 = use p and q)", "number", 0, required=False, help="8 to 1024 bits each.")], _textbook)
add("diffie-hellman", G_ASYM, "Diffie-Hellman key exchange", "Two parties agree on a secret in public. Use your own prime or generate one.",
    [P("p", "Prime p (blank = generate)", "text", "", required=False, maxlen=4000), P("g", "Generator g (blank = 2)", "text", "", required=False),
     P("bits", "Prime size when generating (bits)", "number", 128, help="16 to 1024."), P("a", "Alice's secret (blank = random)", "text", "", required=False),
     P("b", "Bob's secret (blank = random)", "text", "", required=False)],
    lambda p: M.diffie_hellman(p.get("p", ""), p.get("g", ""), int(p.get("bits") or 128), p.get("a", ""), p.get("b", "")), numbers=[34, 57])


def _elg(p: dict[str, Any]) -> dict:
    return M.elgamal(p["op"], p.get("message", ""), p.get("p", ""), p.get("g", ""), int(p.get("bits") or 128), p.get("private", ""), p.get("public", ""))


add("elgamal", G_ASYM, "ElGamal", "Public-key encryption based on the discrete logarithm. Generate keys, then encrypt and decrypt.",
    [P("op", "Operation", "select", "generate", ["generate", "encrypt", "decrypt"]), P("message", "Message (or token to decrypt)", "textarea", "", required=False),
     P("p", "Prime p (blank = generate)", "text", "", required=False, maxlen=4000), P("g", "Generator g", "text", "2", required=False),
     P("bits", "Prime size when generating", "number", 128, required=False), P("public", "Public y (to encrypt)", "text", "", required=False, maxlen=4000),
     P("private", "Private x (to decrypt)", "text", "", required=False, maxlen=4000)], _elg, numbers=[35])
CURVE = P("curve", "Curve", "select", "secp256r1", ["secp256r1", "secp384r1", "secp521r1", "secp256k1"])


def _ecc(p: dict[str, Any]) -> dict:
    return M.ecc_run(p["op"], p["curve"], p.get("message", ""), p.get("public_pem", ""), p.get("private_pem", ""), p.get("passphrase", ""))


add("ecc", G_ASYM, "Elliptic-curve encryption (ECIES)", "Generate EC keys, encrypt to a public key (ECDH + HKDF + AES-GCM), decrypt with the private key.",
    [P("op", "Operation", "select", "generate", ["generate", "encrypt", "decrypt"]), CURVE, P("message", "Message (or token)", "textarea", "", required=False),
     P("public_pem", "Public key PEM", "textarea", "", required=False), P("private_pem", "Private key PEM", "textarea", "", required=False),
     P("passphrase", "Passphrase", "text", "", required=False)], _ecc, numbers=[36])
add("ecdh", G_ASYM, "ECDH key agreement", "Two parties derive the same secret from elliptic-curve keys (including X25519).",
    [P("curve", "Curve", "select", "x25519", ["x25519", "secp256r1", "secp384r1", "secp521r1", "secp256k1"])], lambda p: M.ecdh_run(p["curve"]), numbers=[37])


def _signverify(kind: str) -> Callable[[dict[str, Any]], dict]:
    def run(p: dict[str, Any]) -> dict:
        if p["op"] == "sign":
            return M.sign_run(kind, p["message"], p.get("private_pem", ""), p.get("passphrase", ""), int(p.get("bits") or 2048), p.get("curve", "secp256r1"), p.get("hash_name", "sha256"))
        return M.verify_run(p.get("public_pem", ""), p["message"], p.get("signature", ""), p.get("hash_name", "sha256"))
    return run


def sign_entry(id: str, title: str, kind: str, number: int | None, extra: list[dict[str, Any]], summary: str) -> None:
    add(id, G_SIG, title, summary,
        [P("op", "Operation", "select", "sign", ["sign", "verify"]), P("message", "Message", "textarea", "Message to sign")] + extra +
        [P("hash_name", "Hash", "select", "sha256", ["sha256", "sha384", "sha512", "sha3-256"], required=False),
         P("private_pem", "Private key PEM (blank = generate a demo key)", "textarea", "", required=False), P("passphrase", "Private key passphrase", "text", "", required=False),
         P("public_pem", "Public key PEM (to verify)", "textarea", "", required=False), P("signature", "Signature, base64 (to verify)", "textarea", "", required=False)],
        _signverify(kind), numbers=[number] if number else [])


sign_entry("rsa-sign", "RSA signature (PSS)", "rsa", 49, [P("bits", "Demo key size (bits)", "number", 2048, required=False)], "Sign with the private key, verify with the public key.")
sign_entry("dsa-sign", "DSA signature", "dsa", 50, [P("bits", "Demo key size (bits)", "select", "2048", ["1024", "2048", "3072"], required=False)], "Digital Signature Algorithm.")
sign_entry("ecdsa-sign", "ECDSA signature", "ec", 38, [P("curve", "Curve", "select", "secp256r1", ["secp256r1", "secp384r1", "secp521r1", "secp256k1"], required=False)], "Elliptic-curve DSA.")
sign_entry("ed25519-sign", "Ed25519 signature", "ed25519", None, [], "Modern, fast, deterministic signatures.")
ENTRIES[-2]["numbers"] = [38, 51]

# ------------------------------------------------------------------ hashing (39-48)
HDATA = [P("data", "Text", "textarea", "hello world", required=False), P("data_format", "Text format", "select", "text", ["text", "hex", "base64"], required=False),
         P("file_b64", "...or choose a file", "file", "", required=False)]


def _hash(algo_param: str | None, fixed: str | None = None) -> Callable[[dict[str, Any]], dict]:
    def run(p: dict[str, Any]) -> dict:
        algo = fixed or p[algo_param or "algorithm"]
        if p.get("file_b64"):
            data, fmt = p["file_b64"], "base64"
        else:
            data, fmt = p.get("data", ""), p.get("data_format", "text")
        return M.hash_run(algo, data, fmt, int(p.get("digest_size") or 0), p.get("key", ""))
    return run


for num, hid, title, algo, note in [(39, "md5", "MD5", "md5", "Broken: collisions in seconds."), (40, "sha1", "SHA-1", "sha1", "Broken for signatures."),
                                    (41, "sha256", "SHA-256", "sha256", "Standard secure hash."), (42, "sha512", "SHA-512", "sha512", "Longer SHA-2 variant.")]:
    add(hid, G_HASH, title, note, HDATA, _hash(None, algo), numbers=[num])
add("sha3", G_HASH, "SHA-3", "Keccak-based family (224/256/384/512).", [P("algorithm", "Variant", "select", "sha3-256", ["sha3-224", "sha3-256", "sha3-384", "sha3-512"])] + HDATA,
    _hash("algorithm"), numbers=[43])
add("blake2", G_HASH, "BLAKE2", "BLAKE2b / BLAKE2s with optional key and chosen digest length.",
    [P("algorithm", "Variant", "select", "blake2b", ["blake2b", "blake2s"]), P("digest_size", "Digest bytes (blank = maximum)", "number", 0, required=False),
     P("key", "Key (optional)", "text", "", required=False)] + HDATA, _hash("algorithm"), numbers=[44])
add("file-integrity", G_HASH, "File integrity check", "Hash a file with several algorithms and compare with a published checksum.",
    [P("file_b64", "File", "file", ""), P("expected", "Expected checksum (optional)", "text", "", required=False),
     P("algorithm", "Shown digest", "select", "sha256", ["md5", "sha1", "sha256", "sha512", "sha3-256", "blake2b"], required=False)],
    lambda p: M.integrity_check(p["file_b64"], p.get("expected", ""), p.get("algorithm", "sha256")), numbers=[45])
add("hmac", G_HASH, "HMAC", "Keyed hash for message authentication. The key can be any length.",
    [P("algorithm", "Hash", "select", "sha256", ["md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3-256", "sha3-512"]), P("key", "Key (any length)", "textarea", "secret"),
     P("key_format", "Key format", "select", "text", ["text", "hex", "base64"], required=False), P("data", "Message", "textarea", "message"),
     P("verify", "Expected HMAC (optional, to verify)", "text", "", required=False)],
    lambda p: M.hmac_run(p["algorithm"], p["key"], p["data"], p.get("key_format", "text"), "text", p.get("verify", "")), numbers=[46])
add("bcrypt", G_HASH, "bcrypt", "Adaptive password hash. Passwords of any length are pre-hashed so none of them is silently truncated.",
    [P("op", "Operation", "select", "hash", ["hash", "check"]), P("password", "Password (any length)", "textarea", ""),
     P("rounds", "Cost (4-16)", "number", 12, required=False), P("hashed", "Hash to check against", "text", "", required=False)],
    lambda p: M.bcrypt_run(p["op"], p["password"], int(p.get("rounds") or 12), p.get("hashed", "")), numbers=[47])
add("argon2", G_HASH, "Argon2id", "Memory-hard password hash, the current OWASP recommendation.",
    [P("op", "Operation", "select", "hash", ["hash", "check"]), P("password", "Password (any length)", "textarea", ""),
     P("memory_kib", "Memory (KiB, up to 262144)", "number", 65536, required=False), P("iterations", "Passes (1-100)", "number", 3, required=False),
     P("lanes", "Lanes (1-64)", "number", 4, required=False), P("hashed", "Hash to check against", "text", "", required=False)],
    lambda p: M.argon2_run(p["op"], p["password"], int(p.get("memory_kib") or 65536), int(p.get("iterations") or 3), int(p.get("lanes") or 4), p.get("hashed", "")), numbers=[48])

# ------------------------------------------------------------------ signatures / auth (52-56)


def _mac(p: dict[str, Any]) -> dict:
    if p["kind"] == "AES-CMAC":
        return M.cmac_run(p["key"], p["data"], "text", p.get("verify", ""))
    return M.hmac_run(p["kind"].replace("HMAC-", "").lower(), p["key"], p["data"], "text", "text", p.get("verify", ""))


add("mac", G_SIG, "Message authentication code (MAC)", "HMAC (any key length) or AES-CMAC (hex key).",
    [P("kind", "MAC", "select", "HMAC-SHA256", ["HMAC-SHA256", "HMAC-SHA512", "HMAC-SHA3-256", "AES-CMAC"]),
     P("key", "Key (text for HMAC, hex for AES-CMAC)", "textarea", "secret"), P("data", "Message", "textarea", "message"),
     P("verify", "Expected tag (optional)", "text", "", required=False)], _mac, numbers=[52])
add("integrity-verification", G_SIG, "Message integrity verification", "See why a plain hash is not enough and an HMAC is: simulate a tampered message.",
    [P("message", "Message", "textarea", "Transfer 100 to Alice"), P("algorithm", "Hash", "select", "sha256", ["sha256", "sha512", "sha3-256"]),
     P("shared_key", "Shared key (any length)", "text", "shared secret"), P("tamper", "Simulate an attacker changing the message", "checkbox", True, required=False)],
    lambda p: M.message_integrity(p["message"], p["algorithm"], p["shared_key"], bool(p.get("tamper"))), numbers=[53])
add("keypair", G_SIG, "Public/private key generation", "Generate RSA, EC, DSA, Ed25519 or X25519 key pairs in PEM form.",
    [P("kind", "Type", "select", "ec", ["rsa", "ec", "dsa", "ed25519", "x25519"]), P("bits", "RSA/DSA size (bits)", "number", 2048, required=False), CURVE,
     P("passphrase", "Passphrase for the private key (optional, any length)", "text", "", required=False)],
    lambda p: M.keygen_run(p["kind"], int(p.get("bits") or 2048), p.get("curve", "secp256r1"), p.get("passphrase", "")), numbers=[54])
add("certificate-generate", G_SIG, "Certificate generation (X.509)", "Create a self-signed certificate, or one issued by a throw-away demo CA.",
    [P("cn", "Common name", "text", "localhost"), P("org", "Organisation (optional)", "text", "", required=False),
     P("sans", "Subject alternative names (comma or line separated)", "textarea", "localhost, 127.0.0.1", required=False),
     P("days", "Valid for (days)", "number", 365), P("key_type", "Key type", "select", "ec", ["ec", "rsa", "ed25519"]),
     P("bits", "RSA size (bits)", "number", 2048, required=False), CURVE, P("issue_from_demo_ca", "Issue from a demo CA (chain of two)", "checkbox", False, required=False),
     P("passphrase", "Passphrase for private key (optional)", "text", "", required=False)],
    lambda p: M.certificate_run(p["cn"], p.get("org", ""), p.get("sans", ""), int(p["days"]), p["key_type"], int(p.get("bits") or 2048), p.get("curve", "secp256r1"),
                                bool(p.get("issue_from_demo_ca")), p.get("passphrase", "")), numbers=[55])
add("certificate-verify", G_SIG, "Certificate verification", "Check signature, issuer, dates and host name.",
    [P("pem", "Certificate PEM", "textarea", ""), P("issuer_pem", "Issuer (CA) certificate PEM (blank = self-signed)", "textarea", "", required=False),
     P("hostname", "Host name to check (optional)", "text", "", required=False)],
    lambda p: M.certificate_verify(p["pem"], p.get("issuer_pem", ""), p.get("hostname", "")), numbers=[56])
add("certificate-inspect", G_NET, "Certificate inspection", "Read every important field of a PEM certificate.",
    [P("pem", "Certificate PEM", "textarea", "")], lambda p: M.certificate_inspect(p["pem"]), numbers=[71])

# ------------------------------------------------------------------ key management (57-63)


def _rsa_manage(p: dict[str, Any]) -> dict:
    if p["op"] == "generate":
        return M.keygen_run("rsa", int(p.get("bits") or 2048), "", p.get("passphrase", ""))
    key = M.load_private(p["private_pem"], p.get("passphrase", "")) if p.get("private_pem", "").strip() else None
    if p["op"] == "inspect":
        k = key or M.load_public(p.get("public_pem", ""))
        return out("Key inspected", None, M.describe_key(k))
    if key is None:
        raise CipherError("Paste the private key to re-protect")
    new = M._pem_private(key, p.get("new_passphrase", ""))
    return out("Private key re-encrypted with the new passphrase" if p.get("new_passphrase") else "Private key exported WITHOUT protection", new, M.describe_key(key),
               ["Rotate passphrases regularly and never keep unprotected private keys on shared machines."],
               [{"name": "private_key.pem", "mime": "application/x-pem-file", "base64": M.b64e(new.encode())}])


add("rsa-key-management", G_KEY, "RSA key management", "Generate, inspect fingerprints, and change the passphrase protecting a private key.",
    [P("op", "Operation", "select", "generate", ["generate", "inspect", "change-passphrase"]), P("bits", "Key size (bits)", "number", 2048, required=False),
     P("private_pem", "Private key PEM", "textarea", "", required=False), P("public_pem", "Public key PEM", "textarea", "", required=False),
     P("passphrase", "Current/new passphrase", "text", "", required=False), P("new_passphrase", "New passphrase (blank = remove)", "text", "", required=False)], _rsa_manage, numbers=[58])
add("symmetric-key", G_KEY, "Symmetric key generation", "Random keys of any size (up to 1 MB) from the system's secure random generator.",
    [P("bits", "Key size (bits)", "number", 256, help="8 to 8,000,000 bits."), P("fmt", "Format", "select", "hex", ["hex", "base64"])],
    lambda p: M.symmetric_key_run(int(p["bits"]), p["fmt"]), numbers=[59])
add("secure-random", G_KEY, "Secure random number generator", "Cryptographically secure random bytes, integers, digits, passwords, UUIDs.",
    [P("kind", "Kind", "select", "bytes-hex", ["bytes-hex", "bytes-base64", "integer-bits", "digits", "password", "uuid"]),
     P("count", "Count (bytes / bits / digits / characters / UUIDs)", "number", 32)], lambda p: M.random_run(p["kind"], int(p["count"])), numbers=[60])
add("pbkdf2", G_KEY, "PBKDF2", "Derive a key from a password of any length.",
    [P("password", "Password (any length)", "textarea", "password"), P("salt", "Salt (blank = random)", "text", "", required=False),
     P("salt_format", "Salt format", "select", "text", ["text", "hex", "base64"], required=False),
     P("iterations", "Iterations", "number", 600000, help=f"1 to {M.MAX_ITERATIONS:,}"), P("length", "Output length (bytes)", "number", 32),
     P("algorithm", "Hash", "select", "sha256", ["sha1", "sha256", "sha384", "sha512"])],
    lambda p: M.pbkdf2_run(p["password"], p.get("salt", ""), int(p["iterations"]), int(p["length"]), p["algorithm"], p.get("salt_format", "text")), numbers=[61])
add("hkdf", G_KEY, "HKDF", "Expand a strong secret into one or more keys.",
    [P("ikm", "Input key material (any length)", "textarea", "input secret"), P("ikm_format", "Format", "select", "text", ["text", "hex", "base64"], required=False),
     P("salt", "Salt (optional)", "text", "", required=False), P("info", "Context / info (optional)", "text", "", required=False),
     P("length", "Output length (bytes)", "number", 32), P("algorithm", "Hash", "select", "sha256", ["sha256", "sha384", "sha512"])],
    lambda p: M.hkdf_run(p["ikm"], p.get("salt", ""), p.get("info", ""), int(p["length"]), p["algorithm"], p.get("ikm_format", "text")), numbers=[62])
add("keystore", G_KEY, "Secure key storage", "Seal a secret under a passphrase (scrypt + AES-256-GCM) and open it again.",
    [P("op", "Operation", "select", "store", ["store", "open"]), P("passphrase", "Passphrase (any length)", "textarea", ""),
     P("secret_or_store", "Secret to store, or keystore JSON to open", "textarea", "")],
    lambda p: M.keystore_run(p["op"], p["passphrase"], p["secret_or_store"]), numbers=[63])

# ------------------------------------------------------------------ network (64-72)
add("tls-handshake", G_NET, "TLS handshake demonstration", "A real TLS session between two endpoints inside the server, with every flight decoded.",
    [P("version", "TLS version", "select", "auto", ["auto", "1.2", "1.3"]), P("message", "Application message", "text", "Hello over TLS")],
    lambda p: N.tls_handshake(p["version"], p["message"]), numbers=[64])
add("https-demo", G_NET, "HTTPS demonstration", "A local HTTPS server and client on the loopback interface (nothing leaves this machine).",
    [P("path", "Request path", "text", "/hello", required=False)], lambda p: N.https_demo(p.get("path") or "/hello"), numbers=[65])
add("secure-channel", G_NET, "Secure client-server communication", "Authenticated key agreement plus encrypted messages, with tamper and replay tests.",
    [P("messages", "Messages (one per line)", "textarea", "hello server\nsecond message"), P("tamper", "Attacker flips a bit in message 0", "checkbox", False, required=False),
     P("replay", "Attacker replays an old packet", "checkbox", False, required=False)],
    lambda p: N.secure_channel(p["messages"], bool(p.get("tamper")), bool(p.get("replay"))), numbers=[66])
add("file-crypt", G_NET, "File encryption and decryption", "Encrypt any file with a passphrase of any length; download the .cs1 file; decrypt it later.",
    [P("op", "Operation", "select", "encrypt", ["encrypt", "decrypt"]), P("file_b64", "File", "file", ""), P("name", "File name", "text", "file", required=False),
     P("cipher", "Cipher", "select", "aes", ["aes", "twofish", "blowfish", "3des", "des"]), P("mode", "Mode", "select", "gcm", MODES),
     P("key_bits", "Key size (bits)", "number", 256), SECRET, ITER],
    lambda p: N.file_crypt(p["op"], p["secret"], p["file_b64"], p.get("name", "file"), p["cipher"], p["mode"], int(p["key_bits"]), int(p.get("iterations") or 200000)), numbers=[67])
add("message-crypt", G_NET, "Message encryption and decryption", "Quick AES-256-GCM message encryption with a passphrase of any length.",
    [P("op", "Operation", "select", "encrypt", ["encrypt", "decrypt"]), SECRET, DATA, ITER],
    lambda p: M.symmetric("aes", "gcm", p["op"], p["secret"], p["data"], "passphrase", 256, "text", int(p.get("iterations") or 200000)), numbers=[68])
add("file-transfer", G_NET, "Secure file transfer demonstration", "Chunked, authenticated transfer with a manifest hash; try corrupting a chunk.",
    [P("file_b64", "File", "file", ""), P("name", "File name", "text", "file", required=False), P("chunk_kib", "Chunk size (KiB)", "number", 64, required=False),
     P("tamper_chunk", "Corrupt this chunk (-1 = none)", "number", -1, required=False)],
    lambda p: N.file_transfer(p["file_b64"], p.get("name", "file"), int(p.get("chunk_kib") or 64), int(p.get("tamper_chunk") if p.get("tamper_chunk") not in (None, "") else -1)), numbers=[69])
add("packet-analysis", G_NET, "Packet analysis (Wireshark capture)", "Upload a .pcap captured with Wireshark or tcpdump, or analyse the lab's own TLS demo.",
    [P("pcap_b64", "Capture file (.pcap, optional)", "file", "", required=False, accept=".pcap,.cap")], lambda p: N.packet_analysis(p.get("pcap_b64", "")), numbers=[70],
    level="Wireshark itself is not bundled: capture there, analyse here")
add("python-secure-comm", G_NET, "Secure communication using Python", "A runnable client/server script that uses scrypt and AES-256-GCM.", [],
    lambda p: N.python_sample(), numbers=[72])

# ------------------------------------------------------------------ experiments (73-80)
add("frequency-analysis", G_EXP, "Frequency analysis", "Letter counts, index of coincidence and a Caesar shift guess.",
    [P("text", "Ciphertext or text", "textarea", "")], lambda p: X.frequency_analysis(p["text"]), numbers=[73])
add("brute-force-caesar", G_EXP, "Brute-force Caesar", "Try all keys and rank the results.",
    [P("text", "Ciphertext", "textarea", "Wklv lv d whvw phvvdjh")], lambda p: X.brute_force_caesar(p["text"]), numbers=[74])
add("dictionary-attack", G_EXP, "Dictionary attack (toy dataset)", "Test a hash against a small built-in word list. Shows why salts and slow hashes matter.",
    [P("algorithm", "Hash", "select", "sha256", ["md5", "sha1", "sha256", "sha512"]), P("demo_password", "Demo password to hash (or leave blank and give a hash)", "text", "Summer24", required=False),
     P("target_hash", "Hash to attack (hex)", "text", "", required=False), P("salt", "Salt (try adding one!)", "text", "", required=False),
     P("extra_words", "Extra words (space separated, optional)", "textarea", "", required=False)],
    lambda p: X.dictionary_attack(p["algorithm"], p.get("target_hash", ""), p.get("demo_password", ""), p.get("salt", ""), p.get("extra_words", "")), numbers=[75])
add("avalanche", G_EXP, "Avalanche effect", "Flip single input bits and measure how much of the output changes.",
    [P("text", "Input", "text", "The quick brown fox"), P("bits_to_flip", "Bits to test", "number", 64, required=False)],
    lambda p: X.avalanche(p["text"], int(p.get("bits_to_flip") or 64)), numbers=[76])
add("sym-vs-asym", G_EXP, "Symmetric vs asymmetric comparison", "Measure AES, RSA, X25519 and ECDSA on this server.", [], lambda p: X.symmetric_vs_asymmetric(), numbers=[77])
add("hash-comparison", G_EXP, "Hashing comparison", "Speed, digest size and status of every hash.",
    [P("megabytes", "Data size (MiB, 1-64)", "number", 8, required=False)], lambda p: X.hash_comparison(int(p.get("megabytes") or 8)), numbers=[78])
add("steganography", G_EXP, "Image steganography (LSB)", "Hide a message in the least significant bits of an image, then extract it.",
    [P("op", "Operation", "select", "embed", ["embed", "extract"]), P("image_b64", "Image (PNG, BMP or JPEG; use the PNG output to extract)", "file", "", accept="image/*"),
     P("message", "Message to hide", "textarea", "", required=False), P("bits", "Bits per colour channel (1-4)", "number", 1, required=False)],
    lambda p: X.stego(p["op"], p["image_b64"], p.get("message", ""), int(p.get("bits") or 1)), numbers=[79])
add("password-strength", G_EXP, "Password strength analysis", "Entropy, common-pattern checks and crack-time estimates. The password is not stored or logged.",
    [P("password", "Password (any length)", "textarea", "")], lambda p: X.password_strength(p["password"]), numbers=[80])


# ============================================================ public API
BY_ID = {e["id"]: e for e in ENTRIES}


def catalog() -> dict[str, Any]:
    items = [{k: v for k, v in e.items() if k != "run"} for e in ENTRIES]
    groups: list[str] = []
    for e in ENTRIES:
        if e["group"] not in groups:
            groups.append(e["group"])
    return {"count": len(items), "groups": groups, "techniques": items,
            "practicals": sorted({n for e in ENTRIES for n in e["numbers"]})}


def _coerce(spec: dict[str, Any], raw: Any) -> Any:
    kind = spec["type"]
    if kind == "checkbox":
        return raw in (True, "true", "True", "1", 1, "on")
    if raw is None:
        raw = ""
    if kind == "number":
        if raw == "":
            if spec["required"]:
                raise CipherError(f"{spec['label']} is required")
            return ""
        try:
            number = float(raw)
        except (TypeError, ValueError):
            raise CipherError(f"{spec['label']} must be a number") from None
        if not math.isfinite(number) or number != int(number):
            raise CipherError(f"{spec['label']} must be a whole number")
        return int(number)
    if not isinstance(raw, str):
        raise CipherError(f"{spec['label']} must be text")
    if len(raw) > spec["maxlen"]:
        raise CipherError(f"{spec['label']} is too long (limit {spec['maxlen']:,} characters)")
    if kind == "select":
        if raw == "" and not spec["required"]:
            return spec["default"]
        if raw not in spec["options"]:
            raise CipherError(f"{spec['label']} must be one of: {', '.join(spec['options'])}")
    if raw == "" and spec["required"] and kind != "file" and spec["default"] != "":
        pass
    if raw == "" and spec["required"] and spec["name"] not in ("text", "data", "message", "password", "passphrase"):
        raise CipherError(f"{spec['label']} is required")
    return raw


def run(technique_id: str, params: dict[str, Any]) -> dict[str, Any]:
    entry = BY_ID.get(technique_id)
    if entry is None:
        raise CipherError("Unknown technique")
    clean: dict[str, Any] = {}
    total = 0
    for spec in entry["params"]:
        value = _coerce(spec, params.get(spec["name"], spec["default"] if spec["type"] in ("select", "checkbox") else ""))
        if isinstance(value, str):
            total += len(value)
        clean[spec["name"]] = value
    if total > 3 * MAX_FIELD:
        raise CipherError("The combined input is too large")
    try:
        result = entry["run"](clean)
    except CipherError:
        raise
    except (ValueError, TypeError, KeyError, OverflowError, IndexError) as exc:
        raise CipherError(f"Could not complete {entry['title']}: {str(exc)[:160] or 'check the inputs'}") from None
    result["technique"] = technique_id
    return result
