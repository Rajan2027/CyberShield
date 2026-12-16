"""A working CBC padding-oracle attack (Vaudenay, 2002) against real AES-128-CBC
(via the `cryptography` library), demonstrating why "tell the caller whether the
padding was valid" is such a dangerous thing for a decryption endpoint to leak.

Everything here is in-process: `PaddingOracleService` plays the role of a server
that decrypts a ciphertext and reveals only whether its PKCS#7 padding was valid -
never the plaintext, never the key. `decrypt_with_oracle` plays the role of the
attacker, recovering the full plaintext using nothing but that one bit of
information, one byte at a time, without ever learning the key. No network
connection is involved - this is the same vulnerability real padding-oracle CVEs
exploit, reproduced locally for teaching, not a tool aimed at any real service.
"""
from __future__ import annotations

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK_SIZE = 16  # AES block size, in bytes


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


class PaddingError(ValueError):
    pass


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    if not data or len(data) % block_size != 0:
        raise PaddingError("data length is not a multiple of the block size")
    pad_len = data[-1]
    if pad_len == 0 or pad_len > block_size:
        raise PaddingError("invalid padding length byte")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise PaddingError("padding bytes do not match the expected value")
    return data[:-pad_len]


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    padded = pkcs7_pad(plaintext)
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def aes_cbc_decrypt_raw(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypts without touching padding - used internally by the oracle so it can
    check padding validity itself (and so the attack code below never needs the key)."""
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


class PaddingOracleService:
    """Stands in for a vulnerable server: holds a secret key the caller never
    sees, and exposes exactly one bit of information per query - whether a given
    (iv, ciphertext) pair decrypts to validly-PKCS7-padded data. This is precisely
    the bug class behind real padding-oracle vulnerabilities (ASP.NET's
    CVE-2010-3332 "Padding Oracle" issue among the most famous): the *content*
    of decryption errors (or even just a timing difference) leaking through an
    API that was only ever supposed to say "accepted" or "rejected"."""

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16, 24, or 32 bytes")
        self._key = key

    def is_padding_valid(self, iv: bytes, ciphertext: bytes) -> bool:
        try:
            pkcs7_unpad(aes_cbc_decrypt_raw(self._key, iv, ciphertext))
            return True
        except PaddingError:
            return False

    def encrypt(self, plaintext: bytes, iv: bytes) -> bytes:
        """Not part of the oracle interface an attacker would have - provided so
        tests/demos can produce a real ciphertext to attack."""
        return aes_cbc_encrypt(self._key, iv, plaintext)


def _decrypt_block_with_oracle(oracle: PaddingOracleService, prev_block: bytes,
                                target_block: bytes) -> bytes:
    """Recovers one block of plaintext using only the oracle's yes/no padding
    answers against a crafted previous block - the heart of the Vaudenay attack.
    For each position from the end of the block backward, it tries all 256
    values for that position of a forged "previous block", looking for the one
    that makes the padding come out valid; from that it derives one byte of the
    AES decryption's raw (pre-XOR) intermediate state, and from THAT, one byte of
    real plaintext (by XORing with the real previous block) - without ever
    knowing the key.
    """
    block_size = len(target_block)
    intermediate = bytearray(block_size)  # D_K(target_block), the cipher's raw decryption output
    plaintext = bytearray(block_size)

    for pad_val in range(1, block_size + 1):
        pos = block_size - pad_val
        forged = bytearray(block_size)
        # For every byte already solved (to the right of `pos`), set the forged
        # block so that, combined with the *known* intermediate value there, it
        # produces the padding byte we're currently targeting (`pad_val`).
        for i in range(pos + 1, block_size):
            forged[i] = intermediate[i] ^ pad_val

        found = False
        for guess in range(256):
            forged[pos] = guess
            if oracle.is_padding_valid(bytes(forged), target_block):
                # Could be a genuine hit, or (only possible when pad_val == 1) an
                # accidental ".. 02 02" pattern one byte to the left. Disambiguate
                # by perturbing the byte just before `pos`, if there is one: a
                # real pad_val==1 match stays valid; a false one won't.
                if pad_val == 1 and pos > 0:
                    probe = bytearray(forged)
                    probe[pos - 1] ^= 0xFF
                    if not oracle.is_padding_valid(bytes(probe), target_block):
                        continue
                intermediate[pos] = guess ^ pad_val
                plaintext[pos] = intermediate[pos] ^ prev_block[pos]
                found = True
                break
        if not found:
            raise RuntimeError(
                f"padding oracle attack failed to find a valid byte at position {pos} "
                f"(pad_val={pad_val}) - this should not happen against a correct oracle"
            )
    return bytes(plaintext)


def decrypt_with_oracle(oracle: PaddingOracleService, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypts an entire ciphertext using only `oracle.is_padding_valid` - never
    the key, never a non-oracle decryption call. Returns the plaintext with its
    PKCS#7 padding already stripped."""
    block_size = len(iv)
    if len(ciphertext) % block_size != 0 or not ciphertext:
        raise ValueError("ciphertext length must be a non-zero multiple of the block size")

    blocks = [iv] + [ciphertext[i:i + block_size] for i in range(0, len(ciphertext), block_size)]
    plaintext = bytearray()
    for i in range(1, len(blocks)):
        prev_block, target_block = blocks[i - 1], blocks[i]
        plaintext += _decrypt_block_with_oracle(oracle, prev_block, target_block)
    return pkcs7_unpad(bytes(plaintext), block_size)
