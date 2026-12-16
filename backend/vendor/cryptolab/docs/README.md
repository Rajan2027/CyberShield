# cryptolab

A hands-on cryptography lab: implement and break classic ciphers, then run two
*working* attacks against deliberately-vulnerable toy constructions - a CBC
padding oracle and a naive SHA-256 secret-prefix MAC. Everything runs
in-process and locally. Nothing here makes a network call, and nothing here is
aimed at a real system: the "servers" in this lab are plain Python objects that
hold a secret in memory and expose exactly the (flawed) interface a real
vulnerable service might, so you can see *why* these constructions break, not
be handed a tool for attacking anything real.

## What's inside

### Classical ciphers (`cryptolab/classical.py`)
Caesar (shift), Vigenere (repeating-key shift), and monoalphabetic
substitution. All three preserve case and pass non-letters through unchanged,
the standard convention that makes frequency analysis work cleanly.

### Frequency analysis (`cryptolab/freq_analysis.py`)
The statistical toolkit the breakers below are built on:
- **Chi-squared goodness-of-fit** against standard English letter frequencies
  (lower score = looks more like English).
- **Index of coincidence (IC)** - the probability two random letters from a
  text are the same letter. Real English clusters around 0.0667; a uniform
  random letter stream (or a Vigenere ciphertext column split at the wrong key
  length) sits near 1/26 ≈ 0.0385. This gap is what lets you *detect* a
  repeating key's length without knowing it in advance.

### Ciphertext-only breakers (`cryptolab/breakers.py`)
- `crack_caesar` - brute-forces all 26 shifts, picks the one with the lowest
  chi-squared score.
- `crack_vigenere` - detects the key length via average IC across candidate
  column splits, then Caesar-cracks each column independently.
- `crack_repeating_xor` - the byte-oriented analogue of Vigenere-breaking:
  detects the key length via the classic normalized-Hamming-distance technique
  (from the Cryptopals challenges), then brute-forces each column's single-byte
  XOR key by frequency analysis (with a penalty for non-printable output, so a
  wrong key that happens to minimize chi-squared on an almost-empty letter set
  doesn't win by producing garbage).

### CBC padding oracle (`cryptolab/padding_oracle.py`)
`PaddingOracleService` plays a server that decrypts a ciphertext with real
AES-128-CBC (via the `cryptography` library) and reveals only whether the
result's PKCS#7 padding was valid - never the plaintext, never the key. That
single bit of information is enough: `decrypt_with_oracle` implements the
Vaudenay (2002) attack, recovering the *entire* plaintext of any ciphertext the
oracle will decrypt, purely from its yes/no answers, one byte at a time,
without ever learning the key. This is the same bug class behind real-world
padding-oracle CVEs (ASP.NET's widely-cited 2010 vulnerability among them):
leaking *any* distinguishable signal - an error message, a status code, even a
timing difference - about whether decryption padding was valid is enough to
break CBC's confidentiality completely.

### SHA-256 length extension (`cryptolab/sha256_pure.py`, `cryptolab/length_extension.py`)
`sha256_pure.py` is a from-scratch, spec-following SHA-256 implementation
(cross-checked against `hashlib.sha256` in the test suite for every message
length that matters) - reimplemented here because `hashlib` doesn't let you
inject a custom starting state, and that's exactly the one feature a
length-extension attack needs. `VulnerableMac` plays a server authenticating
messages as `SHA256(secret || message)`, a construction that looks secure
("only someone who knows the secret could produce that hash") but isn't:
SHA-256, like most hash functions, is built by chaining a compression function
block by block, and its digest *is* the compression function's full internal
state after the last block. `forge_length_extension` resumes hashing from a
leaked digest - reinterpreted as that internal state - to compute a valid tag
for `secret || original_message || glue_padding || attacker_suffix`, without
ever learning `secret`. (HMAC, which this project does *not* attack, exists
specifically to defeat this - its nested construction means a forger would
need to find a second preimage, not just resume hashing.)

## Try it from the command line

```
cryptolab crack-caesar "uwwjlpthkxlxdhwx"
cryptolab crack-vigenere "<ciphertext>" --max-key-len 20
cryptolab crack-xor ciphertext.bin --max-key-len 40
cryptolab demo-padding-oracle --message "a secret message"
cryptolab demo-length-extension --message "user=alice&admin=false" --suffix "&admin=true"
```

## Known limitations

Both ciphertext-only cryptanalysis techniques here (Vigenere-breaking via IC,
and repeating-XOR-breaking via Hamming distance) are genuinely *statistical*:
they need enough ciphertext relative to the key length for a real signal to
separate from sampling noise. Two specific things fell out of that during
development, both documented here rather than "fixed" by tuning thresholds
until a particular test passed:

- **Short ciphertext relative to key length.** With too little text, the
  index of coincidence for the *correct* Vigenere key length can occasionally
  dip, by chance, below the index of coincidence for an unrelated length -
  there just aren't enough letters per key-stream position for the statistic
  to settle. The fix isn't a smarter algorithm, it's more ciphertext (the test
  suite uses ~470-character samples for exactly this reason, after a shorter
  ~280-character sample was found to fail this way during development - see
  `docs/TESTING.md`).

- **Period ambiguity.** Both techniques fundamentally cannot distinguish a key
  of length *N* from a key of length *2N, 3N,* etc.: a column split at any
  exact multiple of the true period is, by construction, just as internally
  consistent as a split at the true period itself, so it scores similarly well.
  `guess_xor_key_length` is built to prefer the *smallest* such length it finds
  (which gives the following per-column byte-recovery step the most samples to
  work with, and is usually - but not provably, on a finite noisy sample - the
  true period). The test suite checks the real invariant this guarantees -
  that the detected length is *a* multiple of the true key length, and that
  decryption still succeeds, because recovery works correctly at any multiple
  of the true period - rather than requiring exact equality. A key of length 1
  is the fully degenerate case of this ambiguity (every length is "a multiple
  of 1"), so there's no reliable way to detect that its period is exactly 1
  from Hamming distance alone; `crack_single_byte_xor` exists precisely for
  that case and doesn't need key-length detection at all.

Neither limitation applies to the two attacks against the toy vulnerable
constructions (padding oracle, length extension) - those are deterministic:
given a correct oracle (or a correct guess of the secret's length), they
recover the exact plaintext (or forge a MAC that verifies) every time, with no
statistical uncertainty.
