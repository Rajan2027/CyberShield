import pytest

from cryptolab.length_extension import VulnerableMac, forge_length_extension


class TestVulnerableMac:
    def test_verify_accepts_genuine_tag(self):
        mac = VulnerableMac(b"my-secret-key")
        message = b"transfer=100&to=alice"
        assert mac.verify(message, mac.tag(message))

    def test_verify_rejects_tampered_message(self):
        mac = VulnerableMac(b"my-secret-key")
        message = b"transfer=100&to=alice"
        tag = mac.tag(message)
        assert not mac.verify(b"transfer=999&to=alice", tag)

    def test_verify_rejects_wrong_tag(self):
        mac = VulnerableMac(b"my-secret-key")
        assert not mac.verify(b"hello", b"\x00" * 32)


class TestForgeLengthExtension:
    def test_forged_message_verifies_against_the_real_service(self):
        secret = b"super-secret-key-16b"
        service = VulnerableMac(secret)
        original_message = b"user=alice&admin=false"
        original_mac = service.tag(original_message)

        forged = forge_length_extension(
            original_message=original_message,
            original_mac=original_mac,
            suffix=b"&admin=true",
            secret_length=len(secret),
        )

        assert service.verify(forged.message, forged.mac)
        # the forged message must actually contain the attacker's suffix and
        # extend (not replace) the original message
        assert forged.message.startswith(original_message)
        assert forged.message.endswith(b"&admin=true")

    @pytest.mark.parametrize("secret_length", [0, 1, 13, 16, 32, 55, 64, 100])
    @pytest.mark.parametrize("message_length", [0, 1, 10, 55, 64, 130])
    def test_forgery_works_across_boundary_lengths(self, secret_length, message_length):
        # Secret and message lengths are swept across SHA-256's 64-byte block
        # boundary (55/56/64 are the classic edge cases for the 0x80 + length
        # padding scheme) to make sure the glue padding is computed correctly
        # in every case, not just the common one.
        import os

        secret = os.urandom(secret_length)
        message = os.urandom(message_length)
        service = VulnerableMac(secret)
        tag = service.tag(message)

        forged = forge_length_extension(message, tag, b"evil-suffix", secret_length)
        assert service.verify(forged.message, forged.mac)

    def test_forgery_fails_with_wrong_secret_length(self):
        secret = b"super-secret-key-16b"
        service = VulnerableMac(secret)
        message = b"user=alice&admin=false"
        tag = service.tag(message)

        forged = forge_length_extension(message, tag, b"&admin=true", len(secret) + 1)
        assert not service.verify(forged.message, forged.mac)

    def test_does_not_require_the_secret(self):
        # sanity: forge_length_extension's signature never accepts a secret -
        # this test documents (rather than enforces at runtime) that the
        # attack only ever uses the public message, its MAC, and the secret's
        # *length*.
        import inspect

        params = inspect.signature(forge_length_extension).parameters
        assert "secret" not in params
