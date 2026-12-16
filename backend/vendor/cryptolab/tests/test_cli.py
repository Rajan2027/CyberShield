from cryptolab.cli import main
from cryptolab.classical import caesar_encrypt, vigenere_encrypt

LONG_TEXT = (
    "the quick brown fox jumps over the lazy dog while thinking about "
    "cryptography and how classical ciphers can be broken using nothing "
    "more than statistics about how often each letter appears in normal "
    "english writing which turns out to be a remarkably powerful technique "
    "it is amazing how much information leaks through simple letter counts "
    "when the underlying message is long enough for the statistics to settle "
    "down and reveal the true periodic structure hidden inside the ciphertext "
    "given enough text almost any classical cipher eventually gives itself away"
)


class TestCrackCaesarCommand:
    def test_recovers_plaintext(self, capsys):
        ciphertext = caesar_encrypt(LONG_TEXT, 11)
        exit_code = main(["crack-caesar", ciphertext])
        out = capsys.readouterr().out
        assert exit_code == 0
        assert "best shift: 11" in out
        assert LONG_TEXT in out


class TestCrackVigenereCommand:
    def test_recovers_key_and_plaintext(self, capsys):
        ciphertext = vigenere_encrypt(LONG_TEXT, "crypto")
        exit_code = main(["crack-vigenere", ciphertext])
        out = capsys.readouterr().out
        assert exit_code == 0
        assert "recovered key: crypto" in out


class TestCrackXorCommand:
    def test_recovers_plaintext_from_file(self, tmp_path, capsys):
        # Repeating-key XOR's key-length detector needs more ciphertext than
        # the Vigenere breaker to get a reliable signal (see
        # guess_xor_key_length's docstring in breakers.py), so this uses a
        # longer sample than the other CLI tests.
        key = b"secretkey"
        long_text = (LONG_TEXT + " ") * 4
        data = long_text.encode()
        ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
        file_path = tmp_path / "ct.bin"
        file_path.write_bytes(ct)

        exit_code = main(["crack-xor", str(file_path)])
        out = capsys.readouterr().out
        assert exit_code == 0
        assert long_text in out


class TestDemoPaddingOracleCommand:
    def test_runs_and_matches(self, capsys):
        exit_code = main(["demo-padding-oracle", "--message", "a short secret"])
        out = capsys.readouterr().out
        assert exit_code == 0
        assert "matches original: True" in out


class TestDemoLengthExtensionCommand:
    def test_runs_and_forgery_is_accepted(self, capsys):
        exit_code = main([
            "demo-length-extension",
            "--message", "user=bob&admin=false",
            "--suffix", "&admin=true",
            "--secret-length", "20",
        ])
        out = capsys.readouterr().out
        assert exit_code == 0
        assert "server accepts forged message: True" in out
