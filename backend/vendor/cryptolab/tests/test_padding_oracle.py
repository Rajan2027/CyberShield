import os

import pytest

from cryptolab.padding_oracle import (
    BLOCK_SIZE,
    PaddingError,
    PaddingOracleService,
    aes_cbc_encrypt,
    decrypt_with_oracle,
    pkcs7_pad,
    pkcs7_unpad,
)


class TestPkcs7:
    def test_pad_adds_correct_length(self):
        padded = pkcs7_pad(b"hello")
        assert len(padded) % BLOCK_SIZE == 0
        pad_len = padded[-1]
        assert padded[-pad_len:] == bytes([pad_len]) * pad_len

    def test_pad_adds_full_block_when_already_aligned(self):
        data = b"x" * BLOCK_SIZE
        padded = pkcs7_pad(data)
        assert len(padded) == BLOCK_SIZE * 2
        assert padded[-1] == BLOCK_SIZE

    def test_unpad_inverts_pad(self):
        for length in range(0, 40):
            data = bytes(range(length % 256)) if length else b""
            data = os.urandom(length)
            assert pkcs7_unpad(pkcs7_pad(data)) == data

    def test_unpad_rejects_bad_length(self):
        with pytest.raises(PaddingError):
            pkcs7_unpad(b"1234567890123456")  # last byte 0x36 (54) > block size

    def test_unpad_rejects_zero_padding(self):
        data = b"1234567890123" + bytes([0, 0, 0])
        with pytest.raises(PaddingError):
            pkcs7_unpad(data)

    def test_unpad_rejects_mismatched_padding_bytes(self):
        data = b"1234567890123" + bytes([3, 3, 2])  # last byte says 2, but bytes say [3,3,2]... wrong
        with pytest.raises(PaddingError):
            pkcs7_unpad(data)

    def test_unpad_rejects_wrong_total_length(self):
        with pytest.raises(PaddingError):
            pkcs7_unpad(b"not16bytes")


class TestPaddingOracleService:
    def test_valid_round_trip_is_accepted(self):
        key, iv = os.urandom(16), os.urandom(16)
        oracle = PaddingOracleService(key)
        ct = oracle.encrypt(b"a secret message", iv)
        assert oracle.is_padding_valid(iv, ct)

    def test_corrupted_ciphertext_usually_rejected(self):
        key, iv = os.urandom(16), os.urandom(16)
        oracle = PaddingOracleService(key)
        ct = bytearray(oracle.encrypt(b"a secret message, long enough for two blocks", iv))
        ct[-1] ^= 0xFF  # corrupt the last byte of the last block
        assert not oracle.is_padding_valid(iv, bytes(ct))

    def test_rejects_bad_key_length(self):
        with pytest.raises(ValueError):
            PaddingOracleService(b"short")


class TestDecryptWithOracle:
    @pytest.mark.parametrize(
        "plaintext",
        [
            b"",
            b"a",
            b"exactly16bytes!!",
            b"spans multiple AES blocks of 16 bytes each, quite a few of them",
            b"1234567890123456789012345678901",  # 33 bytes - block boundary + 1
        ],
    )
    def test_recovers_plaintext_without_the_key(self, plaintext):
        key, iv = os.urandom(16), os.urandom(16)
        oracle = PaddingOracleService(key)
        ct = oracle.encrypt(plaintext, iv)
        recovered = decrypt_with_oracle(oracle, iv, ct)
        assert recovered == plaintext

    def test_attack_never_touches_the_key_attribute_directly(self):
        # the oracle's secret key is name-mangled/private; this is a structural
        # check that the service doesn't expose it by another name an attack
        # could casually reach for.
        key = os.urandom(16)
        oracle = PaddingOracleService(key)
        assert not hasattr(oracle, "key")

    def test_rejects_non_multiple_of_block_size(self):
        key, iv = os.urandom(16), os.urandom(16)
        oracle = PaddingOracleService(key)
        with pytest.raises(ValueError):
            decrypt_with_oracle(oracle, iv, b"not a multiple of 16")

    def test_rejects_empty_ciphertext(self):
        key, iv = os.urandom(16), os.urandom(16)
        oracle = PaddingOracleService(key)
        with pytest.raises(ValueError):
            decrypt_with_oracle(oracle, iv, b"")


class TestAesCbcEncrypt:
    def test_same_plaintext_different_iv_gives_different_ciphertext(self):
        key = os.urandom(16)
        ct1 = aes_cbc_encrypt(key, os.urandom(16), b"same message")
        ct2 = aes_cbc_encrypt(key, os.urandom(16), b"same message")
        assert ct1 != ct2

    def test_rejects_bad_key_length(self):
        with pytest.raises((ValueError, TypeError)):
            aes_cbc_encrypt(b"short", os.urandom(16), b"data")
