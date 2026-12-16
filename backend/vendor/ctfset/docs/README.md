# ctfset

A small, self-contained CTF: 8 challenges across web exploitation, cryptography,
binary/reverse engineering, and forensics, spread from easy to hard. Everything runs
locally - no internet access needed to solve any challenge, and the one challenge
with a live service binds to `127.0.0.1` only.

## Rules

- Run the web challenges only on your own machine - `web/run.py` binds to
  `127.0.0.1:5050` and talks to nothing else. Do not change the host to `0.0.0.0` or
  expose it to a network.
- The reverse-engineering binaries are small, harmless ELF executables built from the
  C source in `solutions/src/` (included, so you can read exactly what you're
  running). They read a line from stdin and print a short message - nothing else.
- Flags all look like `CTFSET{...}`.

## Challenges

| # | Category | Difficulty | Name | Where |
|---|---|---|---|---|
| 1 | Web exploitation | Easy | Hidden Route | `web/` (run it, then visit `/robots.txt`) |
| 2 | Web exploitation | Medium | Key Leak | `web/` (same running app) |
| 3 | Cryptography | Easy | Layers | `challenges/crypto1_layers/layers.txt` |
| 4 | Cryptography | Hard | Small Primes | `challenges/crypto2_small_primes/ciphertext.txt` |
| 5 | Reverse engineering | Medium | Strings and XOR | `challenges/rev1_xor_strings/strings_chal` |
| 6 | Reverse engineering | Hard | Crackme | `challenges/rev2_crackme/crackme` |
| 7 | Forensics | Easy | Metadata | `challenges/forensics1_metadata/photo.png` |
| 8 | Forensics | Medium | Hidden in Pixels | `challenges/forensics2_stego/hidden.png` |

## Quick start

```bash
cd ctfset
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Challenges 1 and 2 need the local web app running in one terminal:
cd web && python3 run.py
# ... then, in another terminal, curl/browse http://127.0.0.1:5050/

# Challenges 3-8 are just files under challenges/ - open, decode, disassemble, or
# run them as each one calls for. No server needed.
```

No hints beyond each challenge's own `README.md` (in its folder) are given up front -
that's deliberate. If you get stuck, `solutions/` has full write-ups.

## Regenerating the challenges

`scripts/generate_all.py` rebuilds every artifact (including recompiling the two
reverse-engineering binaries) from scratch, deterministically:

```bash
cd scripts && python3 generate_all.py
```

Useful if you want to change a flag, a key, or a password and regenerate everything
consistently - every generator script lives in `scripts/` and is heavily commented.

## Why these are safe to build and share

Every challenge is a standard, widely-taught security-training exercise (the same
style used by picoCTF, OverTheWire, and countless university security courses) built
entirely from scratch for this project - no real exploit kits, no malware, no attacks
on systems anyone doesn't own. The web app only ever talks to `127.0.0.1`, the two
binaries do nothing but read a line and print a message, and the crypto/forensics
challenges are plain local files. Nothing here provides any capability against a
system you don't control.

## Testing

```bash
pip install -r requirements.txt
pytest -q
```

See `docs/TESTING.md` for what's covered and the bugs mutation testing found while
building this.

## Credit / difficulty key

- **Easy** - one clear idea, no tools beyond a browser/text editor.
- **Medium** - combines two ideas, or needs one common tool (`objdump`, `strings`,
  a Python script you write yourself).
- **Hard** - needs you to read disassembly or do real algebra/number theory by hand.
