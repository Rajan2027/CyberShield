"""Cryptography experiments: frequency analysis, brute force, dictionary attack (toy data), avalanche effect,
algorithm comparisons, image steganography and password strength. Attacks run only against data the user supplies
or against the small built-in teaching dataset: there is no network access and no cracking of third-party data.
"""
from __future__ import annotations

import io
import math
import re
import secrets
import time
from collections import Counter

from . import modern as M
from .freq_analysis import ENGLISH_FREQ, chi_squared_stat, index_of_coincidence, letters_only
from .modern import CipherError, b64d, b64e, need_int, out

ALPHA = "abcdefghijklmnopqrstuvwxyz"


def _bar(pct: float, scale: float = 2.0) -> str:
    return "#" * int(round(pct * scale))


def _shift(text: str, k: int) -> str:
    return "".join(chr((ord(c) - (65 if c.isupper() else 97) + k) % 26 + (65 if c.isupper() else 97)) if c.isalpha() and c.isascii() else c for c in text)


def frequency_analysis(text: str) -> dict:
    letters = letters_only(text)
    if len(letters) < 2:
        raise CipherError("Enter some text with letters to analyse")
    counts = Counter(letters)
    n = len(letters)
    rows = [f"{c.upper()}  {counts.get(c, 0):>6}  {100 * counts.get(c, 0) / n:5.2f}%  (English {ENGLISH_FREQ[c]:5.2f}%)  {_bar(100 * counts.get(c, 0) / n)}"
            for c in sorted(ALPHA, key=lambda x: -counts.get(x, 0))]
    bigrams = Counter(letters[i:i + 2] for i in range(n - 1)).most_common(10)
    best = min(range(26), key=lambda k: chi_squared_stat(_shift(letters, -k)))
    ic = index_of_coincidence(letters)
    kind = ("close to English plain text or a monoalphabetic cipher (letter pattern preserved)" if ic > 0.055
            else "flat like random text or a polyalphabetic cipher (Vigenère-like)" if ic < 0.05 else "in between: short text or a weak polyalphabetic cipher")
    return out("Frequency analysis", "\n".join(rows),
               {"Letters analysed": n, "Index of coincidence": f"{ic:.4f} (English ≈ 0.0667, random ≈ 0.0385)", "Reading": kind,
                "Most common bigrams": ", ".join(f"{b.upper()}×{c}" for b, c in bigrams),
                "If it is a Caesar cipher, the best shift is": f"{best} (try decrypting with shift {best})"},
               ["A monoalphabetic cipher keeps these frequencies, only relabelled: the most common cipher letter probably stands for E, T or A.",
                "A flat distribution suggests several alphabets are used: estimate the key length with the index of coincidence."])


def brute_force_caesar(text: str) -> dict:
    if not letters_only(text):
        raise CipherError("Enter some ciphertext with letters")
    cands = sorted(((chi_squared_stat(letters_only(_shift(text, -k))), k) for k in range(26)))
    lines = [f"shift {k:>2}  score {sc:9.1f}  {_shift(text, -k)[:90]}" for sc, k in cands[:26]]
    k = cands[0][1]
    return out(f"Brute force finished: 25 keys tried, best shift is {k}", "\n".join(lines),
               {"Most likely key": k, "Most likely plaintext": _shift(text, -k)[:300], "Keys tried": 25,
                "Ranking": "lowest chi-squared score = letter frequencies closest to English"},
               ["A Caesar cipher has only 25 useful keys, so trying all of them is instant. Key space size is the first thing an attacker counts.",
                "Very short texts can rank the wrong shift first: read the top few candidates."])


TOY_WORDS = """password admin welcome login letmein monkey dragon master sunshine princess shadow football baseball
qwerty abc123 iloveyou trustno1 superman batman hello freedom whatever michael jennifer jordan hunter ranger
buster thomas robert soccer hockey killer george charlie andrew harley summer winter spring autumn secret
computer internet network security cyber shield rocket planet galaxy orange banana purple silver golden
cookie coffee pepper ginger cherry london paris delhi india china japan canada flower tiger lion eagle
wizard knight castle pirate ninja cricket tennis guitar piano music movie matrix system server access
root toor test guest user default changeme passw0rd p@ssword letmein1 welcome1 admin123 qwerty123 india123""".split()
LEET = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"})


def _mutations(word: str):
    yield word
    yield word.capitalize()
    yield word.upper()
    yield word.translate(LEET)
    yield word.capitalize().translate(LEET)
    for d in range(100):
        yield f"{word}{d}"
        yield f"{word.capitalize()}{d}"
    for y in (2020, 2021, 2022, 2023, 2024, 2025, 2026):
        yield f"{word}{y}"
        yield f"{word.capitalize()}{y}"
    yield word + "!"
    yield word.capitalize() + "!"
    yield word + "123"
    yield word.capitalize() + "123"


def dictionary_attack(algorithm: str, target_hash: str, demo_password: str, salt: str, extra_words: str) -> dict:
    if algorithm not in ("md5", "sha1", "sha256", "sha512"):
        raise CipherError("Choose md5, sha1, sha256 or sha512 for this demonstration")
    salted = bool(salt)
    if demo_password:
        target = M.hash_data(algorithm, (salt + demo_password).encode()).lower()
        origin = f"computed from the demo password you typed (salt {'used' if salted else 'none'})"
    else:
        target = target_hash.strip().lower()
        if not re.fullmatch(r"[0-9a-f]+", target):
            raise CipherError("Enter a hex hash, or type a demo password to hash")
        origin = "the hash you supplied"
    extra = [w for w in extra_words.split() if w][:20000]
    words = list(dict.fromkeys([w.lower() for w in TOY_WORDS + extra]))
    tries, start, found = 0, time.perf_counter(), None
    hasher = M.HASHES[algorithm]
    for w in words:
        for cand in _mutations(w):
            tries += 1
            if hasher((salt + cand).encode()).hexdigest() == target:
                found = cand
                break
        if found:
            break
    secs = max(time.perf_counter() - start, 1e-9)
    notes = ["This is the teaching dataset only (about 150 words plus simple mutations such as capital letters, digits and leetspeak).",
             "Defence: long random passwords or passphrases, unique salts, and slow hashes such as Argon2id or bcrypt. Plain MD5/SHA hashes can be tested at billions per second on a GPU."]
    if not salted:
        notes.append("No salt was used, so identical passwords give identical hashes and one precomputed table cracks every account at once.")
    return out("PASSWORD FOUND" if found else "Not found in the toy dictionary", found or "(no match)",
               {"Target hash": target, "Source": origin, "Words in list": len(words), "Guesses made": f"{tries:,}",
                "Time": f"{secs * 1000:.1f} ms ({tries / secs:,.0f} guesses/second on this server)", "Algorithm": algorithm.upper()}, notes)


def _hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b, strict=False))


def avalanche(text: str, bits_to_flip: int = 64) -> dict:
    data = text.encode() or b"The quick brown fox"
    flips = need_int(bits_to_flip, "bit flips to test", 1, 512)
    total = len(data) * 8
    positions = sorted({int(i * total / min(flips, total)) for i in range(min(flips, total))})
    rows, example = [], ""
    for algo in ("md5", "sha1", "sha256", "sha512", "sha3-256", "blake2b"):
        base = bytes.fromhex(M.hash_data(algo, data))
        diffs = []
        for p in positions:
            mod = bytearray(data); mod[p // 8] ^= 1 << (p % 8)
            h = bytes.fromhex(M.hash_data(algo, bytes(mod)))
            diffs.append(100 * _hamming(base, h) / (len(base) * 8))
            if algo == "sha256" and not example:
                example = f"SHA-256 before: {base.hex()}\nSHA-256 after : {h.hex()}\n(one input bit flipped at position {p}: {_hamming(base, h)} of 256 output bits changed)"
        rows.append(f"{algo.upper():<9} average {sum(diffs) / len(diffs):5.2f}% of output bits flipped   (min {min(diffs):5.2f}%, max {max(diffs):5.2f}%)")
    key = secrets.token_bytes(16); block = (data + b"\0" * 16)[:16]
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    enc = lambda k, b: Cipher(M._primitive("aes", k), modes.ECB()).encryptor().update(b)  # noqa: E731  # nosec B305
    base = enc(key, block); adiffs = []
    for p in range(0, 128, max(1, 128 // min(flips, 128))):
        m2 = bytearray(block); m2[p // 8] ^= 1 << (p % 8)
        adiffs.append(100 * _hamming(base, enc(key, bytes(m2))) / 128)
    rows.append(f"AES-128   average {sum(adiffs) / len(adiffs):5.2f}% of ciphertext bits flipped (one plaintext bit flipped, block cipher)")
    return out("Avalanche effect: flipping ONE input bit changes about half of the output", "\n".join(rows) + "\n\n" + example,
               {"Input bytes": len(data), "Bit positions tested": len(positions), "Ideal result": "50%"},
               ["A good hash or cipher behaves like a random function: any tiny change flips each output bit with probability 1/2.",
                "Far below 50% would let an attacker learn about the input from the output."])


def _time(fn, repeat: int = 3) -> float:
    best = float("inf")
    for _ in range(repeat):
        t = time.perf_counter(); fn(); best = min(best, time.perf_counter() - t)
    return best


def symmetric_vs_asymmetric() -> dict:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding as ap, rsa, x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    data = secrets.token_bytes(1 << 20)
    key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    t_aes = _time(lambda: AESGCM(key).encrypt(nonce, data, None))
    rsa_key = rsa.generate_private_key(65537, 2048)
    oaep = ap.OAEP(mgf=ap.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    chunk = secrets.token_bytes(190)
    t_rsa_enc = _time(lambda: rsa_key.public_key().encrypt(chunk, oaep), 20)
    ct = rsa_key.public_key().encrypt(chunk, oaep)
    t_rsa_dec = _time(lambda: rsa_key.decrypt(ct, oaep), 10)
    t_rsa_gen = _time(lambda: rsa.generate_private_key(65537, 2048), 1)
    a, b = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    t_ecdh = _time(lambda: a.exchange(b.public_key()), 50)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    t_sign = _time(lambda: ec_key.sign(b"message", ec.ECDSA(hashes.SHA256())), 20)
    mbps_aes = 1.0 / t_aes
    mbps_rsa = (190 / 1048576) / t_rsa_enc
    rows = [
        "Operation                         Time              Throughput / rate",
        f"AES-256-GCM encrypt 1 MiB         {t_aes * 1000:9.2f} ms     {mbps_aes:10.1f} MiB/s",
        f"RSA-2048 encrypt 190 bytes        {t_rsa_enc * 1000:9.3f} ms     {mbps_rsa:10.3f} MiB/s",
        f"RSA-2048 decrypt 190 bytes        {t_rsa_dec * 1000:9.3f} ms     {(190 / 1048576) / t_rsa_dec:10.3f} MiB/s",
        f"RSA-2048 key generation           {t_rsa_gen * 1000:9.1f} ms",
        f"X25519 key agreement              {t_ecdh * 1000:9.3f} ms     {1 / t_ecdh:10.0f} per second",
        f"ECDSA P-256 signature             {t_sign * 1000:9.3f} ms     {1 / t_sign:10.0f} per second",
    ]
    return out(f"Symmetric AES is about {mbps_aes / mbps_rsa:,.0f}× faster than RSA for bulk data", "\n".join(rows),
               {"Equivalent security": "AES-128 ≈ RSA-3072 ≈ 256-bit elliptic curve (about 128-bit strength)",
                "RSA-2048 limit": "at most 190 bytes per OAEP-SHA256 operation", "Ciphertext growth": "AES-GCM +28 bytes total; RSA-2048 outputs 256 bytes per block"},
               ["Why real systems are hybrid: use asymmetric crypto once to agree on or wrap a key, then a fast symmetric cipher for the data (TLS does exactly this).",
                "Symmetric needs a shared secret already; asymmetric solves key distribution and enables signatures.",
                "Timings are from this server and vary from run to run."])


def hash_comparison(megabytes: int = 8) -> dict:
    mb = need_int(megabytes, "data size (MiB)", 1, 64)
    data = secrets.token_bytes(mb << 20)
    status = {"md5": "BROKEN (collisions)", "sha1": "BROKEN (collisions)", "sha224": "ok", "sha256": "secure", "sha384": "secure", "sha512": "secure",
              "sha3-256": "secure", "sha3-512": "secure", "blake2b": "secure", "blake2s": "secure"}
    rows = ["Algorithm   Digest bits   Speed (MiB/s)   Status"]
    for name in status:
        t = _time(lambda n=name: M.HASHES[n](data).hexdigest(), 2)
        rows.append(f"{name.upper():<11} {len(M.HASHES[name](b'x').hexdigest()) * 4:>11}   {mb / t:>13.0f}   {status[name]}")
    return out(f"Hash comparison on {mb} MiB of random data", "\n".join(rows),
               {"Data hashed": f"{mb} MiB", "Note": "speed depends on this server's CPU"},
               ["Fast hashes are good for integrity checks and bad for passwords: use Argon2id or bcrypt to store passwords.",
                "Digest length sets collision resistance: about half of the digest bits."])


# --------------------------------------------------------------- steganography
MAGIC = b"CSTG"


def _image_lib():
    try:
        from PIL import Image
    except ImportError:
        raise CipherError("Image support needs the Pillow package (pip install pillow)") from None
    Image.MAX_IMAGE_PIXELS = 40_000_000
    return Image


def stego(op: str, image_b64: str, message: str = "", bits: int = 1) -> dict:
    Image = _image_lib()
    bits = need_int(bits, "bits per colour channel", 1, 4)
    try:
        img = Image.open(io.BytesIO(b64d(image_b64))).convert("RGB")
    except Exception:
        raise CipherError("Could not read that image. Use a PNG, BMP or JPEG picture.") from None
    orig = img.tobytes()
    flat = bytearray(orig)
    capacity = len(flat) * bits // 8 - 8
    if op == "embed":
        payload = message.encode("utf-8")
        blob = MAGIC + len(payload).to_bytes(4, "big") + payload
        if len(payload) > capacity:
            raise CipherError(f"The message is {len(payload):,} bytes but this image holds only {capacity:,} bytes at {bits} bit(s) per channel. Use a bigger picture, more bits or a shorter message.")
        stream = "".join(f"{b:08b}" for b in blob)
        stream += "0" * (-len(stream) % bits)
        mask = 0xFF ^ ((1 << bits) - 1)
        for i in range(0, len(stream), bits):
            idx = i // bits
            flat[idx] = (flat[idx] & mask) | int(stream[i:i + bits], 2)
        mse = sum((flat[i] - orig[i]) ** 2 for i in range(0, min(len(flat), 300_000))) / max(1, min(len(flat), 300_000))
        res = Image.frombytes("RGB", img.size, bytes(flat))
        buf = io.BytesIO(); res.save(buf, "PNG")
        psnr = "no visible change (identical)" if mse == 0 else f"{10 * math.log10(255 ** 2 / mse):.1f} dB (above 40 dB is invisible to the eye)"
        return out("Message hidden in the image", f"Embedded {len(payload):,} bytes. Download the PNG below and keep it as PNG.",
                   {"Image size": f"{img.size[0]}×{img.size[1]}", "Capacity": f"{capacity:,} bytes at {bits} bit(s) per channel", "Quality (PSNR)": psnr},
                   ["Save as PNG: JPEG compression destroys the hidden bits. Social networks often re-compress uploads, which also destroys them.",
                    "Hiding is not encryption: anyone who knows to look can read it. Encrypt the message first for real secrecy.",
                    "LSB hiding is easy to detect statistically (steganalysis)."],
                   [{"name": "stego.png", "mime": "image/png", "base64": b64e(buf.getvalue())}])
    # extract
    mask = (1 << bits) - 1
    def read(nbytes: int, offset_bits: int = 0) -> bytes:
        s = []
        need = nbytes * 8 + offset_bits
        for idx in range((need + bits - 1) // bits):
            if idx >= len(flat):
                break
            s.append(f"{flat[idx] & mask:0{bits}b}")
        stream = "".join(s)[offset_bits:offset_bits + nbytes * 8]
        return bytes(int(stream[i:i + 8], 2) for i in range(0, len(stream) - 7, 8))
    head = read(8)
    if head[:4] != MAGIC:
        raise CipherError("No hidden message found. Check that this is the PNG made by the embed step and that the bits-per-channel setting is the same.")
    length = int.from_bytes(head[4:8], "big")
    if length > capacity:
        raise CipherError("The hidden header is inconsistent: wrong bits-per-channel setting?")
    body = read(8 + length)[8:]
    return out("Hidden message found", body.decode("utf-8", "replace"), {"Message bytes": length, "Bits per channel": bits})


# -------------------------------------------------------------- password strength
COMMON = set("""password 123456 12345678 qwerty abc123 letmein monkey 111111 iloveyou admin welcome login passw0rd 1234567890 dragon
football baseball master sunshine princess shadow superman trustno1 000000 123123 654321 qwerty123 password1 1q2w3e4r zaq12wsx""".split())
WALKS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "abcdefghijklmnopqrstuvwxyz")


def password_strength(password: str) -> dict:
    if not password:
        raise CipherError("Type a password to analyse (it is not stored or logged)")
    pool = (26 * bool(re.search("[a-z]", password)) + 26 * bool(re.search("[A-Z]", password)) + 10 * bool(re.search(r"\d", password))
            + 33 * bool(re.search(r"[^A-Za-z0-9]", password)))
    import zlib
    effective = min(len(password), len(zlib.compress(password.encode(), 9)))  # repetition adds length but not unpredictability
    entropy = effective * math.log2(max(pool, 2))
    entropy = min(entropy, len(set(password)) * 12)  # a few distinct symbols repeated cannot be strong
    issues = []
    low = password.lower()
    if low in COMMON or re.sub(r"\d+$", "", low) in COMMON:
        issues.append("is (or starts from) one of the most common passwords"); entropy = min(entropy, 10)
    if re.search(r"(.)\1{2,}", password):
        issues.append("repeats the same character 3+ times"); entropy -= 8
    for walk in WALKS:
        for i in range(len(walk) - 3):
            seg = walk[i:i + 4]
            if seg in low or seg[::-1] in low:
                issues.append(f"contains the sequence '{seg}'"); entropy -= 10
                break
        else:
            continue
        break
    if re.search(r"(19|20)\d\d", password):
        issues.append("contains something that looks like a year"); entropy -= 6
    if len(set(password)) < max(3, len(password) // 3):
        issues.append("uses very few different characters"); entropy -= 8
    entropy = max(entropy, 1.0)
    guesses = 2.0 ** min(entropy - 1, 1000)
    scenarios = [("Online attack, rate-limited (100 guesses/s)", 1e2), ("Offline, fast hash such as MD5 (10 billion/s)", 1e10),
                 ("Offline, bcrypt cost 12 (about 10,000/s)", 1e4), ("Offline, Argon2id on a GPU farm (about 1,000/s)", 1e3)]

    def human(seconds: float) -> str:
        if seconds > 1e30:
            return "far longer than the age of the universe"
        for unit, size in (("centuries", 3.15e9), ("years", 3.15e7), ("days", 86400), ("hours", 3600), ("minutes", 60)):
            if seconds >= size:
                return f"{seconds / size:,.1f} {unit}" if seconds / size < 1e6 else f"{seconds / size:.2e} {unit}"
        return "under a minute" if seconds >= 1 else "instantly"
    rows = [f"{label:<48} {human(guesses / rate)}" for label, rate in scenarios]
    score = ("very weak" if entropy < 28 else "weak" if entropy < 36 else "fair" if entropy < 60 else "strong" if entropy < 80 else "very strong")
    tips = ["This is an estimate that treats characters as random. Real attackers try dictionary words with common substitutions first, so a password a person invented (for example 'Tr0ub4dor&3') is much weaker than the number shows.",
            "Length beats complexity: a random 4-5 word passphrase is both strong and memorable.",
            "Use a different password for every site, kept in a password manager, and turn on two-factor authentication."]
    if issues:
        tips.insert(0, "Weaknesses found: this password " + "; ".join(issues) + ".")
    return out(f"Password strength: {score} (about {entropy:.0f} bits)", "\n".join(rows),
               {"Length": len(password), "Character pool": pool, "Estimated entropy": f"{entropy:.1f} bits", "Average guesses needed": f"{guesses:.3g}",
                "Checks": "; ".join(issues) or "no common patterns found"}, tips)
