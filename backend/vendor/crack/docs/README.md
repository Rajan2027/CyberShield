# crack

An offline password/hash cracking lab: generate your own practice hashes, then crack
them with a dictionary attack, rule-based mutations (case, leet, common suffixes/years),
or brute force - plus a password-strength estimator to see why length beats complexity.

## Why this is safe to build and use

Everything here works on **local files containing hashes you generated yourself** (the
`generate` command does this, from a password it picked or one you give it). There is no
network code anywhere in this tool, no "try this against a login page" feature, and no
cracking of hashes you didn't create. Using these same *techniques* - dictionary attacks,
mutation rules, brute force - against a real login endpoint, someone else's password
database, or any account that isn't yours is a completely different, illegal activity
that this tool deliberately provides no help with.

## Install

```bash
cd crack
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
```

No third-party dependencies.

## Quick start

```bash
# 1. Make your own practice hashes - and an answer key so you can check yourself.
crack generate --wordlist wordlists/top500.txt --count 10 --algo md5 --out practice.hashes --answers practice.answers

# 2. Try a plain dictionary attack first (will likely crack few/none - see why below).
crack dict practice.hashes --wordlist wordlists/top500.txt

# 3. Try the rules attack (adds case variants, leetspeak, year/digit suffixes).
crack rules practice.hashes --wordlist wordlists/top500.txt

# 4. Peek at the answer key once you're done (or stuck).
cat practice.answers
```

`generate` deliberately picks a *mutated* form of a wordlist entry (like `Dragon2020` or
`p455w0rd`), not the plain word - so step 2 mostly fails and step 3 is the one that
actually needs to do its job, which is the point of having two separate attack modes.

## Other commands

```bash
crack identify 5f4dcc3b5aa765d61d8327deb882cf99      # guess the algorithm from hash length
crack brute practice.hashes --charset lower --max-len 4   # pure brute force
crack strength "Tr0ub4dor&3"                          # entropy + rough crack-time estimate
```

`brute` refuses to start (without `--yes`) if the search space is huge, since brute force
over anything but short passwords and small character sets is astronomically slow - that
refusal is itself part of the lesson.

## Supported hash formats

A hash file is one target per line:
```
algo:hash                 # e.g. md5:5f4dcc3b5aa765d61d8327deb882cf99
algo:salt:hash             # salt applied as sha256((salt + password))
label:algo:hash             # with your own label (e.g. a username) instead of a line number
label:algo:salt:hash
```
Supported algorithms: `md5`, `sha1`, `sha256`, `sha512`. The salting scheme
(`hash(salt + password)`) is a simple, explicit teaching construction, not a real KDF -
real systems should use bcrypt/scrypt/argon2, which are *designed* to be slow and are
why the `strength` command's bcrypt estimate is so much larger than its md5/sha256 ones.

## Testing

```bash
pip install -e ".[dev]"
pytest -q
```

See `docs/TESTING.md` for coverage and the bugs/mutation checks found while building it.

## Known limitations

- No bcrypt/scrypt/argon2 support (only fast general-purpose hashes) - adding a real slow
  KDF would need a third-party library and is a natural next step, not included here.
- The mutation rule set and built-in wordlist are small and hand-curated for teaching,
  not the enormous rule files/wordlists (rockyou.txt and friends) real tools ship with.
- Brute force is single-threaded pure Python - it's for seeing how the *search space*
  explodes with length/charset, not for actually cracking anything beyond a few characters
  in reasonable time.
