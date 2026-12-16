"""Guided lessons for the training edition.

Each lesson has a short explanation, a pointer to the tool that teaches it, and one exercise whose numbers differ for
every learner. The exercise is rebuilt on the server from a keyed hash of the learner and lesson, so the answer is
never stored, never sent to the browser, and two students sitting side by side get different questions.
The worked solution is shown only after a correct answer.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import random
import re
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class Exercise:
    prompt: str
    check: Callable[[str], bool]
    solution: str
    kind: str = "text"           # text | number | choice
    choices: list[str] = field(default_factory=list)
    shown: str = ""              # data to display in a code block (ciphertext, digest, snippet)


@dataclass
class Lesson:
    id: str
    module: str                  # id of the page that teaches it
    module_title: str
    title: str
    minutes: int
    level: str
    objective: str
    steps: list[str]
    hints: list[str]
    build: Callable[[random.Random], Exercise]


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().casefold())


def _letters(text: str) -> str:
    return re.sub(r"[^a-z]", "", text.casefold())


def rng_for(secret: str, learner: str, lesson_id: str) -> random.Random:
    digest = hmac.new(secret.encode(), f"lesson|{lesson_id}|{learner}".encode(), hashlib.sha256).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))  # nosec B311 - exercise variety, not security


# ---- 1. Caesar ---------------------------------------------------------------------------------
_PHRASES = ["meet me at the library", "the answer is hidden in plain sight", "never reuse a password",
            "keys must stay secret", "update your software today", "attack at dawn is a bad password",
            "check the sender before you click", "backups save your weekend"]


def _caesar(r: random.Random) -> Exercise:
    plain, shift = r.choice(_PHRASES), r.randint(3, 23)
    cipher = "".join(chr((ord(c) - 97 + shift) % 26 + 97) if c.isalpha() else c for c in plain).upper()
    return Exercise("This message was encrypted with a Caesar cipher. Decrypt it and type the plain text.",
                    lambda a: _letters(a) == _letters(plain),
                    f"The shift was {shift}: each letter moved {shift} places forward, so you move each one {shift} back. "
                    f"The message is \"{plain}\".", shown=cipher)


# ---- 2. Hash a word ----------------------------------------------------------------------------
_WORDS = ["harbor", "lantern", "puzzle", "orbit", "violet", "anchor", "meadow", "cobalt", "ember", "glacier",
          "saffron", "thunder", "whisper", "compass", "marble", "juniper"]


def _hash_word(r: random.Random) -> Exercise:
    word = r.choice(_WORDS)
    full = hashlib.sha256(word.encode()).hexdigest()
    return Exercise(f"Compute the SHA-256 hash of the lowercase word \"{word}\" (no spaces, no newline). "
                    "Type the first 8 hexadecimal characters.",
                    lambda a: _norm(a) == full[:8],
                    f"SHA-256(\"{word}\") = {full}. The first 8 characters are {full[:8]}. Changing a single letter "
                    "would give a completely different hash, which is why hashes can prove a file has not changed.")


# ---- 3. Identify a digest ----------------------------------------------------------------------
_ALGOS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}


def _digest_id(r: random.Random) -> Exercise:
    name = r.choice(list(_ALGOS))
    digest = hashlib.new(name, str(r.getrandbits(64)).encode()).hexdigest()
    return Exercise("Which hash algorithm most likely produced this digest? Count its characters.",
                    lambda a: _norm(a).replace("-", "").replace(" ", "") == name,
                    f"It has {len(digest)} hexadecimal characters. MD5 gives 32, SHA-1 gives 40, SHA-256 gives 64 and "
                    f"SHA-512 gives 128, so this is {name.upper()}. Length narrows it down but does not prove it.",
                    kind="choice", choices=["md5", "sha1", "sha256", "sha512"], shown=digest)


# ---- 4. Password entropy -----------------------------------------------------------------------
_SETS = [("lowercase letters only", 26), ("lowercase letters and digits", 36),
         ("upper- and lowercase letters", 52), ("upper- and lowercase letters and digits", 62)]


def _entropy(r: random.Random) -> Exercise:
    desc, size = r.choice(_SETS)
    n = r.randint(8, 14)
    bits = n * math.log2(size)

    def check(a: str) -> bool:
        try:
            return abs(float(a.strip().replace(",", ".")) - bits) <= 1.0
        except ValueError:
            return False
    return Exercise(f"A password has {n} characters, each chosen at random from {desc} ({size} possible symbols). "
                    "How many bits of entropy does it have? Round to the nearest whole number.", check,
                    f"Entropy = length x log2(symbols) = {n} x log2({size}) = {bits:.1f}, so about {round(bits)} bits. "
                    "Every extra bit doubles the guesses an attacker needs, but this only holds for truly random passwords.",
                    kind="number")


# ---- 5. Single-byte XOR ------------------------------------------------------------------------
_XOR_WORDS = ["open the door", "keep it secret", "rotate your keys", "trust but verify", "least privilege wins",
              "patch early patch often"]


def _xor(r: random.Random) -> Exercise:
    plain, key = r.choice(_XOR_WORDS), r.randint(17, 126)
    cipher = bytes(b ^ key for b in plain.encode()).hex()
    return Exercise("Every byte of this message was XORed with the same secret byte. Recover the plain text.",
                    lambda a: _letters(a) == _letters(plain),
                    f"The key byte was {key}. XORing every byte with it again restores the text: \"{plain}\". "
                    "With only 256 possible keys, single-byte XOR falls to brute force in an instant, and the right "
                    "answer is the one that reads as English.", shown=cipher)


# ---- 6. Toy RSA --------------------------------------------------------------------------------
def _rsa(r: random.Random) -> Exercise:
    p, q = r.choice([(11, 13), (17, 19), (23, 29), (31, 37), (41, 43), (47, 53)])
    phi = (p - 1) * (q - 1)
    e = r.choice([x for x in (3, 5, 7, 11, 13, 17) if math.gcd(x, phi) == 1])
    d = pow(e, -1, phi)

    def check(a: str) -> bool:
        try:
            v = int(a.strip())
        except ValueError:
            return False
        return v > 0 and (v * e) % phi == 1
    return Exercise(f"A toy RSA key uses the primes p = {p} and q = {q}, and the public exponent e = {e}. "
                    "What is the private exponent d? (Any positive d that works is accepted.)", check,
                    f"n = {p * q} and phi = ({p}-1) x ({q}-1) = {phi}. The private exponent is the inverse of e modulo phi: "
                    f"{e} x {d} = {e * d} = 1 (mod {phi}), so d = {d}. Real keys use primes hundreds of digits long, "
                    "which makes finding phi infeasible without factoring n.", kind="number")


# ---- 7. Spot the mistake -----------------------------------------------------------------------
_SNIPPETS = [
    ("weak-hash", "def store(password):\n    digest = hashlib.md5(password.encode()).hexdigest()\n    save(digest)",
     "MD5 is fast and broken, so stolen password hashes are cracked quickly. Use a slow password hash such as bcrypt or Argon2."),
    ("ecb-mode", "cipher = AES.new(key, AES.MODE_ECB)\ndata = cipher.encrypt(pad(message, 16))",
     "ECB encrypts equal blocks to equal ciphertext, leaking patterns. Use an authenticated mode such as AES-GCM."),
    ("hardcoded-secret", 'API_KEY = "prod-key-9f8e7d6c5b4a3921"\nclient = Client(api_key=API_KEY)',
     "A secret in source code ends up in version control and builds. Load it from the environment or a secret manager."),
    ("insecure-random", "import random\nreset_code = str(random.randint(100000, 999999))\nsend_sms(user, reset_code)",
     "The random module is predictable. Security tokens need the secrets module (secrets.randbelow or token_urlsafe)."),
    ("tls-verification-disabled", "response = requests.get(url, verify=False)\nprocess(response.json())",
     "Turning off certificate checks lets anyone on the network impersonate the server. Keep verification on."),
]


def _review(r: random.Random) -> Exercise:
    rule, code, why = r.choice(_SNIPPETS)
    return Exercise("What is the main security problem in this code? Choose one.",
                    lambda a: _norm(a) == rule, f"The problem is {rule}. {why}", kind="choice",
                    choices=[s[0] for s in _SNIPPETS], shown=code)


# ---- 8. DMARC alignment ------------------------------------------------------------------------
def _dmarc(r: random.Random) -> Exercise:
    domain = r.choice(["shop.example", "bank.example", "school.example", "clinic.example"])
    other = "mailer.example"
    spf = r.choice(["pass", "fail"])
    dkim = r.choice(["pass", "fail", "none"])
    spf_dom = r.choice([domain, other])
    dkim_dom = r.choice([domain, other])
    ok = (spf == "pass" and spf_dom == domain) or (dkim == "pass" and dkim_dom == domain)
    lines = [f"From:              billing@{domain}",
             f"SPF result:        {spf} (envelope sender domain: {spf_dom})",
             f"DKIM result:       {dkim}" + (f" (signing domain: {dkim_dom})" if dkim != "none" else " (no signature)")]
    reasons = []
    if spf == "pass":
        reasons.append("SPF passed and " + ("matches" if spf_dom == domain else f"is for {spf_dom}, which does not match") + " the From domain")
    else:
        reasons.append("SPF did not pass")
    if dkim == "pass":
        reasons.append("DKIM passed and " + ("matches" if dkim_dom == domain else f"is for {dkim_dom}, which does not match") + " the From domain")
    else:
        reasons.append("DKIM did not pass")
    return Exercise("DMARC passes when SPF or DKIM passes AND the domain it vouches for matches the visible From domain. "
                    "Does this message pass DMARC?", lambda a: _norm(a) == ("yes" if ok else "no"),
                    f"The answer is {'yes' if ok else 'no'}: " + "; ".join(reasons) + ". Only an aligned pass counts, "
                    "because a spoofer can easily pass SPF for a domain of their own.",
                    kind="choice", choices=["yes", "no"], shown="\n".join(lines))


LESSONS: list[Lesson] = [
    Lesson("caesar", "cryptolab", "Encryption & Decryption Lab", "Break a Caesar cipher", 10, "Beginner",
           "Decrypt a message by finding how far each letter was shifted.",
           ["A Caesar cipher replaces every letter with the one a fixed number of places later in the alphabet. The shift is the key.",
            "There are only 25 useful shifts, so you can try them all. The right one turns the text into readable words.",
            "Open the Encryption & Decryption Lab, choose the Caesar cipher, paste the ciphertext below and try shifts until it reads as English."],
           ["Letter frequency helps: the most common letter in English text is usually E.",
            "Try each shift from 1 to 25 and stop when words appear."], _caesar),
    Lesson("hash-word", "hashing", "Hash Generator & Integrity Checker", "Hash a word with SHA-256", 5, "Beginner",
           "Compute a hash and see why it is used to prove data has not changed.",
           ["A hash function turns any input into a fixed-length fingerprint. The same input always gives the same hash.",
            "Changing even one letter changes the whole hash, and you cannot work backwards from the hash to the input.",
            "Open the Hash Generator, choose SHA-256, type the word exactly as given and read the first 8 characters."],
           ["Use lowercase and no trailing space or newline: a space changes the hash.",
            "Pick SHA-256, not SHA-1 or MD5."], _hash_word),
    Lesson("digest-id", "hashing", "Hash Generator & Integrity Checker", "Identify a hash by its length", 5, "Beginner",
           "Recognise which algorithm produced a digest.",
           ["Each algorithm has a fixed output size: MD5 is 128 bits, SHA-1 160, SHA-256 256 and SHA-512 512.",
            "In hexadecimal each character is 4 bits, so divide the bits by 4 to get the length in characters.",
            "The Hash Generator can identify digests for you. Try it, then check by counting yourself."],
           ["Count the characters in the digest.", "32 characters is MD5, 40 is SHA-1, 64 is SHA-256."], _digest_id),
    Lesson("entropy", "password", "Password Security Analyzer", "Measure password strength in bits", 10, "Beginner",
           "Calculate how many bits of entropy a random password has.",
           ["Entropy measures how many guesses an attacker needs. A password with N bits needs about 2^N guesses.",
            "For a random password, entropy = length x log2(number of possible symbols).",
            "Try different lengths and character sets in the Password Security Analyzer and see how the estimate moves."],
           ["log2(26) is about 4.7 and log2(62) is about 5.95.", "Multiply the length by log2 of the set size."], _entropy),
    Lesson("xor", "attacks", "Cryptographic Attack Simulator", "Crack a single-byte XOR", 10, "Intermediate",
           "Recover a message that was XORed with one secret byte.",
           ["XOR flips bits. Applying the same key byte twice gives back the original, so encryption and decryption are the same step.",
            "A one-byte key has only 256 possibilities, so an attacker can try them all and keep the result that looks like text.",
            "Use the XOR tool in the Cryptographic Attack Simulator with the hex ciphertext below."],
           ["The plain text is lowercase English words.", "Try every key from 1 to 255 and look for readable output."], _xor),
    Lesson("toy-rsa", "pki", "Public Key Cryptography Toolkit", "Find an RSA private key (toy numbers)", 15, "Intermediate",
           "Work out the private exponent for a tiny RSA key to see why factoring matters.",
           ["RSA multiplies two primes p and q to make n. Anyone can use n and the public exponent e, but the private exponent d needs phi = (p-1)(q-1).",
            "d is the number that satisfies e x d = 1 modulo phi (the modular inverse of e).",
            "Real keys use primes hundreds of digits long. Here they are tiny so you can do it by hand or with a few lines of code."],
           ["Compute phi first.", "Try d = 1, 2, 3 ... until (e x d) mod phi equals 1, or use the extended Euclidean algorithm."], _rsa),
    Lesson("spot-bug", "crypto", "Code Security", "Spot the security mistake", 10, "Beginner",
           "Recognise common cryptography mistakes in code.",
           ["Most real-world crypto failures are not broken maths but misuse: weak hashes, bad modes, secrets in code, predictable randomness and disabled checks.",
            "Look at what the code is protecting, then ask whether the tool used is suitable for that job.",
            "Paste similar code into Code Security and compare what the scanner reports with your own answer."],
           ["Ask what the data is: a password, a secret, a token or a network connection?",
            "Look for names like md5, ECB, random, verify=False or a long string assigned to a key."], _review),
    Lesson("dmarc", "phish", "Email & Communication Security", "Read email authentication results", 10, "Intermediate",
           "Decide whether a message passes DMARC from its SPF and DKIM results.",
           ["SPF checks that the sending server is allowed for a domain. DKIM checks a cryptographic signature added by that domain.",
            "DMARC adds alignment: the domain that passed must match the visible From address, or a criminal can pass SPF for their own domain.",
            "Paste a real message into Email & Communication Security to see these results parsed for you."],
           ["You need at least one aligned pass: SPF or DKIM must pass and name the From domain.",
            "A pass for a different domain does not count."], _dmarc),
]
BY_ID = {item.id: item for item in LESSONS}
