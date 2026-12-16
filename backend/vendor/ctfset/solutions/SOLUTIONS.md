# Solutions

Full walkthroughs. Try each challenge yourself first - these spoil everything.

---

## 1. Web - Hidden Route (Easy)

```bash
curl -s http://127.0.0.1:5050/robots.txt
# User-agent: *
# Disallow: /debug-9f3a2b1c/

curl -s http://127.0.0.1:5050/debug-9f3a2b1c/
# {"flag": "CTFSET{robots_dot_txt_is_a_signpost_not_a_lock}", ...}
```

**Lesson:** `robots.txt` is a request to crawlers, not an access control - it tells
you exactly what's "interesting" without protecting it at all.

---

## 2. Web - Key Leak (Medium)

```bash
curl -s http://127.0.0.1:5050/api/admin/flag
# 403 Forbidden - needs X-Api-Key

curl -s http://127.0.0.1:5050/api/status
# {"support_contact": "aW50ZXJuYWwtbm90ZTogYWRtaW4gQVBJIGtleSBmb3IgdGhpcyBlbnZpcm9ubWVudCBpcyBza19saXZlXzhmMmE5MWNk", ...}

echo "aW50ZXJuYWwtbm90ZTogYWRtaW4gQVBJIGtleSBmb3IgdGhpcyBlbnZpcm9ubWVudCBpcyBza19saXZlXzhmMmE5MWNk" | base64 -d
# internal-note: admin API key for this environment is sk_live_8f2a91cd

curl -s -H "X-Api-Key: sk_live_8f2a91cd" http://127.0.0.1:5050/api/admin/flag
# {"flag": "CTFSET{leaked_api_keys_beat_any_firewall}"}
```

**Lesson:** access control and information disclosure are two different bug classes,
but they're often chained together in practice - a "harmless" status endpoint
leaking a secret defeats even a correctly-implemented key check elsewhere.

---

## 3. Crypto - Layers (Easy)

The file is pure hex (every character is `0-9a-f`), so hex-decode first. What comes
out is mixed-case letters only - a strong hint for rot13 next. What's left after
that looks like base64.

```python
import base64, codecs
blob = open("layers.txt").read().strip().splitlines()[-1]
step2 = bytes.fromhex(blob).decode()
step1 = codecs.decode(step2, "rot13")
print(base64.b64decode(step1).decode())
# CTFSET{layers_of_encoding_arent_encryption}
```

---

## 4. Crypto - Small Primes (Hard)

`n` in `ciphertext.txt` is only 5 digits - trivially factorable:

```python
from math import isqrt

n, e = 46927, 17
for p in range(2, isqrt(n) + 1):
    if n % p == 0:
        q = n // p
        break
# p, q = 167, 281

phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)  # Python 3.8+: modular inverse built in

ciphertext = [...]  # from the file
flag = bytes(pow(c, d, n) for c in ciphertext).decode()
# CTFSET{rsa_needs_big_primes_not_small_ones}
```

**Lesson:** RSA's security is entirely about the modulus being infeasible to factor -
the math is otherwise completely public. A 17-bit modulus (this one) offers *zero*
real-world security; real RSA keys use 2048+ bits specifically because factoring
scales so much faster than key generation as the numbers grow.

---

## 5. Reverse - Strings and XOR (Medium)

Running the binary is a dead end - it only ever prints "Access denied.". Pull the
embedded bytes out statically instead:

```bash
objdump -s -j .rodata ./strings_chal
# Contents of section .rodata:
#  2000 ...
```

Copy the hex bytes out (skip the leading `.rodata` boilerplate bytes if you grab the
whole section), then brute-force every single-byte XOR key in Python:

```python
data = bytes.fromhex("...")  # the secret[] bytes, pulled from objdump's hex dump
for key in range(256):
    out = bytes(b ^ key for b in data)
    if out.startswith(b"CTFSET{"):
        print(key, out)
        break
# key 0x5a -> CTFSET{reversing_is_just_patient_reading}
```

**Lesson:** a single-repeating-byte XOR is trivially breakable (only 256
possibilities, and real text has a recognizable shape once decoded) - it's
obfuscation, not encryption.

---

## 6. Reverse - Crackme (Hard)

Disassemble the comparison loop:

```bash
objdump -d ./crackme | less
```

The core loop computes, for each input byte at position `i`:

```c
transformed = (buf[i] + i * 7) % 128;
if (transformed != expected[i]) { /* fail */ }
```

That's linear and fully invertible:

```
input[i] = (expected[i] - 7*i) mod 128
```

Pull `expected[]`'s bytes the same way as challenge 5 (`objdump -s -j .rodata`, or
`nm ./crackme` to find its address and slice it out), then invert:

```python
expected = [...]  # 12 bytes, from .rodata
password = "".join(chr((e - 7 * i) % 128) for i, e in enumerate(expected))
# "unlockme1337"
```

```bash
echo "unlockme1337" | ./crackme
# Flag: CTFSET{patience_plus_disassembly_wins}
```

**Lesson:** per-character checks built from simple, reversible arithmetic don't need
brute force at all once you've read the formula - this is exactly why real password
checks use one-way functions (hashing, not reversible transforms).

---

## 7. Forensics - Metadata (Easy)

```bash
python3 -c "from PIL import Image; print(Image.open('photo.png').text)"
# {'Comment': 'internal QA render - do not publish - CTFSET{metadata_tells_more_than_pixels}', ...}
```

Or with ImageMagick/exiftool if installed: `exiftool photo.png`, or even
`strings photo.png | grep CTFSET`.

**Lesson:** export tools often leave authoring metadata (comments, GPS EXIF tags,
software versions, sometimes even edit history) in files by default - always strip
metadata before sharing anything sensitive.

---

## 8. Forensics - Hidden in Pixels (Medium)

```python
from PIL import Image

img = Image.open("hidden.png").convert("RGB")
w, h = img.size
pixels = img.load()

bits = []
for y in range(h):
    for x in range(w):
        r, _, _ = pixels[x, y]
        bits.append(r & 1)

def bits_to_bytes(bits):
    return bytes(int("".join(map(str, bits[i:i+8])), 2) for i in range(0, len(bits), 8))

length = int.from_bytes(bits_to_bytes(bits[:32]), "big")
flag = bits_to_bytes(bits[32:32 + length * 8]).decode()
print(flag)
# CTFSET{lsb_steganography_hides_in_plain_sight}
```

**Lesson:** flipping the least-significant bit of a color channel changes the pixel
value by at most 1/255 - invisible to the eye, but trivially recoverable once you
know (or guess) the encoding scheme. This is why "it looks fine" is never proof an
image carries no hidden data.
