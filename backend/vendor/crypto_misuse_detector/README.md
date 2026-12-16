# Crypto Misuse Detector

Static analysis for cryptographic misuse in Python source: weak hashes
used for security purposes, insecure randomness for security-sensitive
values, hardcoded keys/IVs, ECB mode, weak/broken ciphers, disabled TLS
certificate verification, and undersized RSA/DSA keys.

Uses Python's `ast` module — **real parsing of real syntax**, not regex
pattern matching — so it understands actual call structure (which
function is being called, with which keyword arguments) rather than
guessing from text patterns. No external dependencies.

## Quick start

```bash
python main.py myproject/
python main.py file1.py file2.py --output report.html
python main.py myproject/ --output report.json
python main.py myproject/ --fail-on HIGH   # exit 1 if any HIGH+ finding — for CI
```

## What it checks

| Rule | Catches | CWE |
|---|---|---|
| `weak-hash` | `hashlib.md5()` / `hashlib.sha1()` in a possibly security-sensitive context | CWE-327 |
| `insecure-random` | `random` module output assigned to a token/secret/password/key-sounding variable | CWE-330 |
| `hardcoded-key` | A string/bytes literal assigned to a variable whose name suggests a crypto key or secret | CWE-321 |
| `hardcoded-iv` | A fixed literal IV/nonce | CWE-329 |
| `ecb-mode` | `MODE_ECB` (pycryptodome) or `modes.ECB()` (`cryptography`) | CWE-327 |
| `weak-cipher` | DES, 3DES/TripleDES, RC4/ARC4, Blowfish constructors | CWE-327 |
| `tls-verification-disabled` | `requests.get(..., verify=False)`, `ctx.check_hostname = False`, `ctx.verify_mode = ssl.CERT_NONE` | CWE-295 |
| `weak-key-size` | `RSA.generate(<2048)`, `generate_private_key(key_size=<2048)` | CWE-326 |

## Why AST instead of regex

A regex scanner matches text; an AST-based one understands *structure* —
it knows `AES.MODE_ECB` passed as the second argument to a call is
meaningfully different from the string `"AES.MODE_ECB"` appearing in a
comment or a docstring, and it can tell a genuine call to `random.randint()`
apart from `self.random_thing()` on an unrelated class. This cuts down
false positives that a naive text search would produce, though it's still
fundamentally heuristic (see "Known limitations" below) — AST analysis
understands syntax, not what your code *means*.

## A real false positive caught during development

An earlier version of `hardcoded-key` matched on bare `"key"` and
`"token"` substrings. Testing it against realistic (non-crypto) code
immediately surfaced the problem:

```python
sort_key = "created_at"      # pagination, not a crypto key
cache_key = "user:123:profile"
primary_key = "id"            # ORM primary key
token = "NEXT"                   # lexer/parser token, not an auth token
```

All four were flagged as "hardcoded cryptographic key/secret" — pure
noise, since none of them are actually keys or tokens in any
security-relevant sense. Fixed by requiring more specific compound terms
(`api_key`, `secret_key`, `auth_token`, `session_token`, etc.) instead of
the bare generic words, which are overloaded for countless non-crypto
purposes in real code. The regression test for this
(`tests/test_false_positives.py`) checks both that the noisy cases now
produce zero findings AND that genuinely crypto-sounding compound names
are still caught.

## A known, accepted false positive: MD5 for non-security purposes

`weak-hash` flags every `hashlib.md5()`/`sha1()` call, including
legitimate non-security uses (a cache key, a checksum for accidental
corruption detection). Static analysis genuinely cannot distinguish "MD5
used to hash a password" from "MD5 used to generate a cache key" — both
look identical at the AST level; the difference is in what happens to the
output afterward, which would need much deeper data-flow analysis to
trace. Rather than hide this gap, the test suite documents it directly:
`test_samples/secure_crypto.py` (otherwise fully fixed) includes one
intentional non-security MD5 use, and the test suite asserts it's *still*
flagged — a known, accepted limitation rather than a silent blind spot.
Review MEDIUM-confidence `weak-hash` findings with that context in mind.

## Confidence levels

Every finding carries a `confidence` field (`low`/`medium`/`high`) since
this is inherently heuristic analysis:
- `hardcoded-key` confidence scales with how "key-like" the literal value
  looks (length, character diversity) — a short, low-entropy value like
  `api_key = "test"` is flagged at low confidence (still worth a look —
  placeholder credentials get forgotten in production more often than
  you'd hope — but less urgent than a long, high-entropy literal).
- Most other rules use a fixed confidence level, since the pattern itself
  (e.g. `MODE_ECB`, `verify=False`) is unambiguous once matched — the
  uncertainty for those is about *context* (is this actually
  security-relevant code?), not about whether the pattern matched correctly.

## Testing

```bash
python tests/run_self_test.py
```

Runs rule-by-rule tests against `test_samples/vulnerable_crypto.py` (one
deliberate instance of every rule — 13 total findings, pinned by an
explicit count test so a future change that silently breaks coverage gets
caught), the false-positive regression tests described above, and an
end-to-end directory-scan test (including a malformed-syntax file to
confirm the scanner skips it gracefully rather than crashing the whole run).

`test_samples/secure_crypto.py` is the fixed counterpart — side-by-side
with the vulnerable version, it doubles as a reference for what each fix
actually looks like in code.

## Architecture

```
main.py                        CLI: arg parsing, output format, --fail-on for CI
detector/
  models.py                     Finding / Severity data model
  rule_defs.py                    Rule metadata (titles, descriptions, remediation, CWE ids, keyword lists)
  analyzer.py                      The ast.NodeVisitor implementing every rule
  engine.py                          Multi-file/directory scanning, error handling
  report.py                            HTML + JSON report rendering
test_samples/
  vulnerable_crypto.py           One deliberate instance of every rule (13 findings)
  secure_crypto.py                 The fixed counterpart (1 documented residual finding — see above)
tests/
  test_rules.py                  Rule-by-rule tests against the real vulnerable sample
  test_false_positives.py          The generic-name regression test described above
  run_self_test.py                  Runs everything + an end-to-end directory-scan test
```

## Known limitations

- **Python only** — no JavaScript/Java/Go/etc. support; each language's
  AST module/library differs, so supporting another language means a
  separate analyzer, not just a config change.
- **No data-flow analysis** — a key stored in one variable and passed
  through several reassignments before reaching a cipher constructor
  won't be traced back to its origin; the hardcoded-key rule only catches
  the direct `key_var = "literal"` pattern at the assignment site.
- **Can't distinguish security from non-security use of a weak hash** —
  see "A known, accepted false positive" above.
- **Name-based heuristics have edges** — the fix for the key/token false
  positive narrows matching to compound terms, which reduces but doesn't
  eliminate the risk of either false positives (an unusual variable name
  that happens to match) or false negatives (a genuine secret stored in a
  variable named something the keyword list doesn't cover, e.g. `k =
  "..."`} — review findings in context rather than treating the tool as
  a final verdict either way.
- **Only covers the specific libraries/patterns implemented** —
  pycryptodome, the `cryptography` library, `hashlib`, `random`/`secrets`,
  `ssl`, and `requests`. A project using a different crypto library
  wouldn't be covered without adding rules for it.

## Suggested extensions

- A data-flow-aware mode (tracking a value through simple reassignment
  chains) to catch hardcoded keys that don't appear as a literal directly
  at the point of use.
- Support for additional languages via their own AST/parser libraries.
- A suppression-comment convention (e.g. `# crypto-misuse: ignore[weak-hash]`)
  for the known false-positive case (non-security MD5 use) so real
  codebases can silence a reviewed-and-accepted finding without losing
  the rule's protection elsewhere in the same file.
- Additional rules: weak JWT algorithm (`alg: none`/HS256-when-RS256-expected,
  overlapping with the API security tester's JWT checks elsewhere in this
  series), insecure deserialization (`pickle.loads` on untrusted input,
  overlapping with VulnNotes' vulnerability #7), and hardcoded salts.
