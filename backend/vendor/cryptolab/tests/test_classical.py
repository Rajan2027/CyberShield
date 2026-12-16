import pytest

from cryptolab.classical import (
    caesar_decrypt,
    caesar_encrypt,
    make_substitution_key,
    substitution_decrypt,
    substitution_encrypt,
    vigenere_decrypt,
    vigenere_encrypt,
)


class TestCaesar:
    def test_encrypt_shifts_letters(self):
        assert caesar_encrypt("abc", 1) == "bcd"

    def test_wraps_around_alphabet(self):
        assert caesar_encrypt("xyz", 3) == "abc"

    def test_preserves_case(self):
        assert caesar_encrypt("Hello, World!", 3) == "Khoor, Zruog!"

    def test_preserves_non_letters(self):
        assert caesar_encrypt("a1 b2!", 1) == "b1 c2!"

    def test_decrypt_inverts_encrypt(self):
        text = "The quick brown fox jumps over the lazy dog."
        for shift in range(26):
            assert caesar_decrypt(caesar_encrypt(text, shift), shift) == text

    def test_shift_zero_is_identity(self):
        assert caesar_encrypt("hello", 0) == "hello"

    def test_negative_shift(self):
        assert caesar_encrypt("bcd", -1) == "abc"


class TestVigenere:
    def test_encrypt_known_vector(self):
        # classic textbook example
        assert vigenere_encrypt("attackatdawn", "lemon") == "lxfopvefrnhr"

    def test_decrypt_inverts_encrypt(self):
        text = "Meet me at the old bridge after midnight."
        key = "shadow"
        assert vigenere_decrypt(vigenere_encrypt(text, key), key) == text

    def test_preserves_case_and_non_letters(self):
        ct = vigenere_encrypt("Hello, World!", "key")
        assert ct[0].isupper()
        assert ct[5] == ","
        assert ct[6] == " "

    def test_key_only_advances_on_letters(self):
        # punctuation/spaces must not consume a key position
        ct1 = vigenere_encrypt("ab", "key")
        ct2 = vigenere_encrypt("a b", "key")
        assert ct1[0] == ct2[0]
        assert ct1[1] == ct2[2]

    def test_rejects_empty_key(self):
        with pytest.raises(ValueError):
            vigenere_encrypt("hello", "")

    def test_rejects_non_alphabetic_key(self):
        with pytest.raises(ValueError):
            vigenere_encrypt("hello", "k3y")

    def test_key_case_insensitive(self):
        assert vigenere_encrypt("hello", "KEY") == vigenere_encrypt("hello", "key")


class TestSubstitution:
    CIPHER_ALPHABET = "qwertyuiopasdfghjklzxcvbnm"

    def test_make_key_builds_full_mapping(self):
        key_map = make_substitution_key(self.CIPHER_ALPHABET)
        assert key_map["a"] == "q"
        assert key_map["z"] == "m"
        assert len(key_map) == 26

    def test_rejects_short_alphabet(self):
        with pytest.raises(ValueError):
            make_substitution_key("abc")

    def test_rejects_non_permutation(self):
        with pytest.raises(ValueError):
            make_substitution_key("a" * 26)

    def test_encrypt_decrypt_round_trip(self):
        key_map = make_substitution_key(self.CIPHER_ALPHABET)
        text = "Attack at dawn, meet at the bridge!"
        ct = substitution_encrypt(text, key_map)
        assert substitution_decrypt(ct, key_map) == text

    def test_preserves_case(self):
        key_map = make_substitution_key(self.CIPHER_ALPHABET)
        assert substitution_encrypt("A", key_map) == "Q"
        assert substitution_encrypt("a", key_map) == "q"

    def test_identity_alphabet_is_no_op(self):
        key_map = make_substitution_key("abcdefghijklmnopqrstuvwxyz")
        assert substitution_encrypt("hello world", key_map) == "hello world"
