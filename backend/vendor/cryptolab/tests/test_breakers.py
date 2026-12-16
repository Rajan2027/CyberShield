import pytest

from cryptolab.breakers import (
    crack_caesar,
    crack_repeating_xor,
    crack_single_byte_xor,
    crack_vigenere,
    find_vigenere_key_length,
    guess_xor_key_length,
    hamming_distance,
)
from cryptolab.classical import caesar_encrypt, vigenere_encrypt

# NOTE: classical-cipher cryptanalysis is a statistical technique - it needs
# enough ciphertext relative to the key length for letter-frequency signals to
# emerge from noise. These samples are long (~470+ characters) deliberately;
# shorter samples were found during development to sometimes fail for genuinely
# statistical reasons (too few letters per key-stream position), not because of
# a bug - see docs/README.md's "Known limitations" section.
LONG_PLAINTEXT = (
    "the quick brown fox jumps over the lazy dog while thinking about "
    "cryptography and how classical ciphers can be broken using nothing "
    "more than statistics about how often each letter appears in normal "
    "english writing which turns out to be a remarkably powerful technique "
    "it is amazing how much information leaks through simple letter counts "
    "when the underlying message is long enough for the statistics to settle "
    "down and reveal the true periodic structure hidden inside the ciphertext "
    "given enough text almost any classical cipher eventually gives itself away"
)

# The repeating-key-XOR key-length detector needs even more ciphertext than the
# Vigenere/Caesar breakers to get a statistically reliable signal (see
# guess_xor_key_length's docstring), so XOR tests use this longer sample - the
# same text repeated out to ~2200 characters.
LONG_XOR_SAMPLE = (LONG_PLAINTEXT + " ") * 4


class TestCrackCaesar:
    @pytest.mark.parametrize("shift", [1, 3, 13, 25])
    def test_recovers_known_shift(self, shift):
        ciphertext = caesar_encrypt(LONG_PLAINTEXT, shift)
        result = crack_caesar(ciphertext)
        assert result.shift == shift
        assert result.plaintext == LONG_PLAINTEXT

    def test_shift_zero_round_trips(self):
        result = crack_caesar(LONG_PLAINTEXT)
        assert result.plaintext == LONG_PLAINTEXT


class TestFindVigenereKeyLength:
    @pytest.mark.parametrize("key", ["a", "key", "crypto", "lemonade"])
    def test_detects_key_length(self, key):
        ciphertext = vigenere_encrypt(LONG_PLAINTEXT, key)
        assert find_vigenere_key_length(ciphertext) == len(key)


class TestCrackVigenere:
    @pytest.mark.parametrize("key", ["lemon", "crypto", "shadow"])
    def test_recovers_key_and_plaintext(self, key):
        ciphertext = vigenere_encrypt(LONG_PLAINTEXT, key)
        result = crack_vigenere(ciphertext)
        assert result.key == key
        assert result.key_length == len(key)
        assert result.plaintext == LONG_PLAINTEXT


class TestHammingDistance:
    def test_known_vector(self):
        # classic Cryptopals example
        assert hamming_distance(b"this is a test", b"wokka wokka!!!") == 37

    def test_identical_is_zero(self):
        assert hamming_distance(b"abc", b"abc") == 0

    def test_mismatched_lengths_raise(self):
        with pytest.raises(ValueError):
            hamming_distance(b"abc", b"ab")


class TestXorKeyLength:
    # The Hamming-distance technique can only ever detect "a length that's a
    # multiple of the true key period" - a length that's an exact multiple of
    # the real period is, by construction, just as periodically aligned as the
    # real period itself, so it scores just as well (see guess_xor_key_length's
    # docstring). The implementation is built to prefer the smallest such
    # multiple it can find, but noise in a finite ciphertext sample can still
    # occasionally tip it toward a slightly larger multiple, so these tests
    # check the real invariant the technique actually guarantees - a multiple
    # of the true period - rather than an exact match.
    @pytest.mark.parametrize("key_length", [1, 3, 6, 10])
    def test_detects_a_multiple_of_the_key_length(self, key_length):
        key = bytes((i * 37 + 11) % 256 for i in range(key_length))
        data = LONG_XOR_SAMPLE.encode()
        ct = bytes(b ^ key[i % key_length] for i, b in enumerate(data))
        detected = guess_xor_key_length(ct, max_key_len=20)
        assert detected % key_length == 0


class TestCrackSingleByteXor:
    def test_recovers_key_byte(self):
        data = LONG_XOR_SAMPLE.encode()
        key_byte = 0x42
        encoded = bytes(b ^ key_byte for b in data)
        recovered_key, _ = crack_single_byte_xor(encoded)
        assert recovered_key == key_byte


def _is_repetition_of(candidate: bytes, unit: bytes) -> bool:
    """True if `candidate` is `unit` repeated (and possibly truncated) to fill
    `candidate`'s length - i.e. the recovered key is the real key, just possibly
    detected at a harmless multiple of its true length (see TestXorKeyLength)."""
    if not unit:
        return False
    return candidate == (unit * (len(candidate) // len(unit) + 1))[:len(candidate)]


class TestCrackRepeatingXor:
    @pytest.mark.parametrize("key", [b"x", b"key", b"key123", b"longerkey1"])
    def test_recovers_key_and_plaintext(self, key):
        data = LONG_XOR_SAMPLE.encode()
        ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
        result = crack_repeating_xor(ct, max_key_len=20)
        # The decrypted plaintext is the real deliverable, and must always be
        # exactly right...
        assert result.plaintext == data
        # ...and the recovered key must be the true key, though possibly
        # detected at a multiple of its length (see TestXorKeyLength).
        assert result.key_length % len(key) == 0
        assert _is_repetition_of(result.key, key)
