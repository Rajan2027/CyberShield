"""Known-answer, round-trip and unlimited-key tests for the extended classical ciphers."""
import re

import pytest

from cryptolab import substitution as S
from cryptolab import transposition as T
from cryptolab.substitution import CipherError

PLAIN = "Attack the castle at dawn and bring twelve ladders for the wall"


def letters(text: str) -> str:
    return re.sub(r"[^A-Z]", "", text.upper())


# ---- published reference vectors ------------------------------------------------------------
@pytest.mark.parametrize("got,want", [
    (lambda: S.additive("HELLO", 3, "encrypt"), "KHOOR"),
    (lambda: S.affine("AFFINECIPHER", 5, 8, "encrypt"), "IHHWVCSWFRCP"),
    (lambda: S.vigenere("ATTACKATDAWN", "LEMON", "encrypt"), "LXFOPVEFRNHR"),
    (lambda: S.autokey("ATTACKATDAWN", "QUEENLY", "encrypt"), "QNXEPVYTWTWP"),
    (lambda: S.playfair("HIDETHEGOLDINTHETREESTUMP", "PLAYFAIR EXAMPLE", "encrypt"), "BMODZBXDNABEKUDMUIXMMOUVIF"),
    (lambda: S.hill("ACT", "GYBNQKURP", "encrypt"), "POH"),
    (lambda: T.rail_fence("WEAREDISCOVEREDFLEEATONCE", 3, "encrypt"), "WECRLTEERDSOEEFEAOCAIVDEN"),
    (lambda: T.enigma("AAAAA"), "BDZGO"),
    (lambda: T.chaocipher("WELLDONEISBETTERTHANWELLSAID", "HXUCZVAMDSLKPEFJRIGTWOBNYQ", "PTLNBQDEOYSFAVZKGJRIHWXUMC", "encrypt"),
     "OAHQHCNYNXTSZJRRHJBYHQKSOUJY"),
])
def test_published_vectors(got, want):
    assert got() == want


def test_enigma_is_reciprocal_with_plugboard_and_rings():
    kwargs = dict(rotors="IV II V", reflector="C", positions="QEV", rings="BDF", plugboard="AB CD EF GH")
    cipher = T.enigma("THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG", **kwargs)
    assert T.enigma(cipher, **kwargs) == "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"


# ---- round trips ----------------------------------------------------------------------------
STREAM = {
    "additive": lambda t, op: S.additive(t, 11, op),
    "multiplicative": lambda t, op: S.multiplicative(t, 7, op),
    "affine": lambda t, op: S.affine(t, 5, 8, op),
    "keyword": lambda t, op: S.keyword_cipher(t, "CYBERSHIELD", op),
    "vigenere": lambda t, op: S.vigenere(t, "LEMON", op),
    "autokey": lambda t, op: S.autokey(t, "QUEEN", op),
    "beaufort": lambda t, op: S.beaufort(t, "LEMON", op),
    "gronsfeld": lambda t, op: S.gronsfeld(t, "31415", op),
    "porta": lambda t, op: S.porta(t, "LEMON", op),
    "trithemius": lambda t, op: S.trithemius(t, op),
    "alberti": lambda t, op: S.alberti(t, "LEMON", op),
    "rail": lambda t, op: T.rail_fence(t, 5, op),
    "scytale": lambda t, op: T.scytale(t, 6, op),
}


@pytest.mark.parametrize("name", STREAM)
def test_stream_round_trip_keeps_case_and_punctuation(name):
    text = "Attack at dawn, bring 12 ladders!"
    assert STREAM[name](STREAM[name](text, "encrypt"), "decrypt") == text


BLOCK = {
    "playfair": lambda t, op: S.playfair(t, "PLAYFAIR EXAMPLE", op),
    "hill": lambda t, op: S.hill(t, "GYBNQKURP", op),
    "four-square": lambda t, op: S.four_square(t, "EXAMPLE", "KEYWORD", op),
    "two-square": lambda t, op: S.two_square(t, "EXAMPLE", "KEYWORD", op),
    "bifid": lambda t, op: S.bifid(t, "SECRET", op, 5),
    "trifid": lambda t, op: S.trifid(t, "FELIX", op, 7),
    "columnar": lambda t, op: T.columnar(t, "ZEBRAS", op),
    "double": lambda t, op: T.double_columnar(t, "ZEBRAS", "CIPHER", op),
    "route": lambda t, op: T.route(t, 7, "spiral-cw", op),
    "myszkowski": lambda t, op: T.myszkowski(t, "TOMATO", op),
    "disrupted": lambda t, op: T.disrupted(t, "KEYWORD", op),
    "nihilist": lambda t, op: T.nihilist(t, "RUSSIAN", "ZEBRAS", op),
    "bazeries": lambda t, op: T.bazeries(t, "81257", op),
    "jefferson": lambda t, op: T.jefferson(t, "CYBERSHIELD", op, 3),
}


@pytest.mark.parametrize("name", BLOCK)
def test_block_round_trip_recovers_the_letters(name):
    enc = BLOCK[name](PLAIN, "encrypt")
    def norm(text: str) -> str:  # digraph ciphers insert padding X and merge I/J by design
        return letters(text).replace("X", "").replace("J", "I")

    assert norm(BLOCK[name](enc, "decrypt")).startswith(norm(PLAIN))


@pytest.mark.parametrize("fn", [T.adfgx, T.adfgvx])
def test_adfgx_round_trip(fn):
    key = "PHQGMEAYLNOFDXKRCVSZWBUTI"
    enc = fn("ATTACK AT ONCE", key, "GERMAN", "encrypt")
    assert set(enc) <= set("ADFGVX")
    assert letters(fn(enc, key, "GERMAN", "decrypt")).startswith("ATTACKATONCE")


def test_vic_and_grille_round_trip():
    enc = T.vic("RETREAT AT DAWN", "SNOWFALL", "encrypt")
    assert letters(T.vic(enc, "SNOWFALL", "decrypt")).startswith("RETREATATDAWN")
    ct, picture = T.grille("MEET ME AT THE OLD MILL", "SECRET", "encrypt")
    assert "#" in picture
    assert letters(T.grille(ct, "SECRET", "decrypt")[0]).startswith("MEETMEATTHEOLDMILL")


def test_homophonic_one_time_pad_vernam():
    key = "any key of any length"
    enc = S.homophonic("MEETATNOON", key, "encrypt")
    assert S.homophonic(enc, key, "decrypt") == "MEETATNOON"
    ct, pad = S.one_time_pad("Hello World", "", "encrypt")
    assert S.one_time_pad(ct, pad, "decrypt")[0] == "Hello World"
    data = b"binary \x00\xff data"
    assert T.vernam(T.vernam(data, b"k" * len(data), "encrypt"), b"k" * len(data), "decrypt") == data


# ---- unlimited keys -------------------------------------------------------------------------
def test_text_keys_of_100000_characters():
    key = "".join("ABCDEFGHIJKLMNOPQRSTUVWXYZ"[(i * 7) % 26] for i in range(100_000))
    for name, fn in (("vigenere", S.vigenere), ("autokey", S.autokey), ("beaufort", S.beaufort), ("porta", S.porta)):
        enc = fn("Attack at dawn", key, "encrypt")
        assert fn(enc, key, "decrypt") == "Attack at dawn", name
    assert T.columnar("ATTACKATDAWN", key[:3000], "decrypt") is not None


def test_numeric_keys_of_any_number_of_digits():
    huge = "7" + "3" * 5000
    assert S.additive("abc", huge, "decrypt") != S.additive("abc", huge, "encrypt")
    assert S.additive(S.additive("Hello", huge, "encrypt"), huge, "decrypt") == "Hello"
    assert S.additive("abc", 10 ** 400 + 3, "encrypt") == S.additive("abc", (10 ** 400 + 3) % 26, "encrypt")
    enc = S.gronsfeld("ATTACKATDAWN", "1234567890" * 500, "encrypt")
    assert S.gronsfeld(enc, "1234567890" * 500, "decrypt") == "ATTACKATDAWN"
    assert T.bazeries(T.bazeries("ATTACKATDAWN", "9" * 400, "encrypt"), "9" * 400, "decrypt").startswith("ATTACKATDAWN")


def test_hill_accepts_large_matrices():
    import random
    rng = random.Random(1)
    while True:
        n = 8
        values = [rng.randrange(26) for _ in range(n * n)]
        key = " ".join(map(str, values))
        try:
            enc = S.hill("ATTACKATDAWNWITHEIGHTLADDERS", key, "encrypt")
            S.hill_inverse(S._matrix_from_key(key))
            break
        except CipherError:
            continue
    assert letters(S.hill(enc, key, "decrypt")).startswith("ATTACKATDAWNWITHEIGHTLADDERS")


def test_invalid_keys_are_rejected_with_clear_errors():
    with pytest.raises(CipherError):
        S.multiplicative("abc", 13, "encrypt")
    with pytest.raises(CipherError):
        S.hill("abc", "AAAA", "encrypt")  # singular matrix
    with pytest.raises(CipherError):
        T.enigma("A", rotors="I I II")
    with pytest.raises(CipherError):
        S.monoalphabetic("abc", "ABC", "encrypt")
