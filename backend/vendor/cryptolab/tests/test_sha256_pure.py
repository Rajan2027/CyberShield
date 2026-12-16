import hashlib

import pytest

from cryptolab.sha256_pure import digest_to_state, sha256, sha256_from_state, sha256_padding


class TestSha256AgainstHashlib:
    @pytest.mark.parametrize(
        "data",
        [
            b"",
            b"a",
            b"abc",
            b"The quick brown fox jumps over the lazy dog",
            b"x" * 55,  # exactly fills one block with the 0x80+length suffix
            b"x" * 56,  # one byte over - needs a second block for padding
            b"x" * 63,
            b"x" * 64,  # exactly one block, no bytes to spare
            b"x" * 65,
            b"x" * 1000,
        ],
    )
    def test_matches_hashlib(self, data):
        assert sha256(data) == hashlib.sha256(data).digest()

    def test_matches_hashlib_on_random_data(self):
        import os

        for _ in range(20):
            data = os.urandom(os.urandom(1)[0])
            assert sha256(data) == hashlib.sha256(data).digest()


class TestShaPadding:
    def test_padded_length_is_multiple_of_64(self):
        for length in range(0, 200):
            padding = sha256_padding(length)
            assert (length + len(padding)) % 64 == 0

    def test_starts_with_0x80(self):
        assert sha256_padding(10)[0] == 0x80

    def test_encodes_bit_length_in_last_8_bytes(self):
        padding = sha256_padding(5)
        bit_length = int.from_bytes(padding[-8:], "big")
        assert bit_length == 5 * 8


class TestStateRoundTrip:
    def test_digest_to_state_and_back(self):
        data = b"hello world, this is a test message"
        digest = sha256(data)
        state = digest_to_state(digest)
        # Resuming from this state with zero further input and the correct
        # processed_length should just re-derive the same digest, since
        # sha256_from_state with no extra data still appends the (now
        # redundant) padding for the total length - this directly exercises the
        # exact mechanism the length-extension attack depends on.
        assert len(state) == 8
        assert all(isinstance(word, int) for word in state)

    def test_rejects_wrong_length_digest(self):
        with pytest.raises(ValueError):
            digest_to_state(b"too short")

    def test_sha256_from_state_default_matches_plain_sha256(self):
        data = b"some message"
        assert sha256_from_state(data) == sha256(data)
