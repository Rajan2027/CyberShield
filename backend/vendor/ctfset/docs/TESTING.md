# Testing

```bash
pip install -r requirements.txt
pytest -q
```

8 tests, no mocking - each one solves its challenge exactly the way a player would,
using only the shipped challenge artifacts (never by importing the generator script's
own answer), and asserts the exact flag comes out.

| Test | Solves it by |
|---|---|
| `test_web1_hidden_route_via_robots_txt` | fetching `/robots.txt`, parsing the `Disallow:` path out of it, and requesting that path |
| `test_web2_key_leak_chain` | confirming the admin endpoint refuses with no key, then base64-decoding the leaked note from `/api/status` to recover the key and using it |
| `test_crypto1_peel_the_layers` | hex-decoding, rot13-decoding, then base64-decoding the published blob, in that order |
| `test_crypto2_factor_and_decrypt` | factoring `n` by plain trial division, deriving the RSA private exponent, and decrypting every ciphertext integer |
| `test_rev1_extract_and_bruteforce_xor` | running the binary first to confirm it never prints the flag, then pulling `.rodata` out with `objdump`, brute-forcing all 256 single-byte XOR keys, and finding the one that produces a `CTFSET{...}` string |
| `test_rev2_recover_password_from_binary_and_unlock_flag` | locating the `expected[]` array via `nm`/`objdump` symbol addresses, inverting the `(c + 7*i) % 128` transform read out of the disassembly to recover the password, feeding it to the binary, and checking a wrong password is rejected |
| `test_forensics1_metadata_comment` | reading the PNG's `Comment` text chunk with Pillow |
| `test_forensics2_lsb_stego` | reading the least-significant bit of the red channel of every pixel, left to right, top to bottom, and decoding the length-prefixed payload |

## Mutation checks

Three mutations were deliberately introduced, confirmed to fail the relevant test,
then reverted:

| Mutation | Result |
|---|---|
| `web2`'s API-key check replaced with `if False: abort(403)` (always allow) | 1 test failed |
| One ciphertext integer in `crypto2`'s published file incremented by 1 | 1 test failed (with a `ValueError`, not just a wrong answer - decrypting the tampered integer produced a byte outside `0-255`, which is itself a useful tell that something's off) |
| One byte of `rev1`'s embedded `secret[]` array flipped directly in the compiled binary | 1 test failed |

## Bugs these tests caught while building

- The `web2` test's own regex for parsing the leaked note required a lowercase
  `"api key"`, but the actual leaked text said `"API key"` - the test failed against
  correct application code until the regex was fixed to be case-insensitive. A good
  reminder that a failing test isn't always the application's fault.
- The `rev2` test computed the password length as 13 instead of 12 (miscounting
  `"unlockme1337"`), so it sliced one extra byte out of the binary's `expected[]`
  array and recovered `"unlockme13378"` instead of `"unlockme1337"` - caught
  immediately by the recovered-password assertion before it ever got to running the
  binary.

## What isn't automated

- Actually *reading* the disassembly by hand for `rev2` (the test derives the
  password from symbol addresses and a known transform, which proves the challenge
  is solvable and that the transform is correctly invertible, but a human doing this
  cold would use `objdump -d`/a disassembler to read the transform out for
  themselves - the test can't simulate "a person reading code and understanding it").
- The web challenges' browser-facing presentation (challenge 1's homepage HTML) is
  checked only by hand, not by a test file.
