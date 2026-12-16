# Scanner accuracy (JavaScript, TypeScript, Java)

Measured with `python -m backend.tests.codescan_accuracy` on the labeled corpus in `backend/tests/corpus/codescan`.
A line ending in `// expect: rule-id` must produce exactly those findings; every other line must produce none.

| Engine | Precision | Recall | Corpus |
| --- | --- | --- | --- |
| Pattern rules (fallback) | 83% | 77% | 57 labeled findings, 5 files |
| Parser (tree-sitter) | 100% | 100% | same |

## How to read these numbers
- **The corpus was written by the project author**, mostly while building the parser engine, so the parser score is optimistic. It measures that the rules do what they claim on the tricky cases we thought of (commented-out code, strings that only mention `md5`, `RSA/ECB/PKCS1Padding`, `Math.random()` used for an animation, placeholder passwords). It does not measure how the scanner behaves on arbitrary real code.
- A second file pair (`heldout_service.ts`, `HeldOut.java`, 12 labeled findings) was written afterwards without changing the engine. It scored 100% on first run apart from one line I had labeled wrongly (a hostname-verifier lambda that returns `true` is a real problem). That exposed a real miss, which is now fixed, so the held-out files are no longer held out.
- Real projects will produce more false positives and misses than this. Treat findings as leads to review.

## What the parser engine does differently
- Understands comments, strings, call arguments and the names around a call. `createHash("sha256")` and a commented-out `md5` are ignored.
- `Math.random()` and `new Random()` are reported only when the surrounding names suggest a token, key, password, session, nonce, salt, OTP or similar.
- Secret detection looks at the name of the variable or property and the value: placeholders, sentences, URLs, environment lookups and short values are ignored.
- `RSA/ECB/...` is not reported as ECB; RSA with PKCS#1 v1.5 padding is reported as its own finding.
- Empty `checkServerTrusted` methods and always-true hostname verifiers are reported.
- Files that do not parse cleanly fall back to the pattern rules. If tree-sitter is not installed, everything uses the pattern rules.

## Not covered
Taint tracking (following a value from one place to another), imports under other names (`import { createHash as h }`), values built from constants or concatenation, Kotlin, Go, PHP, C#, and dependency vulnerability checks.

## Real-project check (2026-12-09)
The parser engine was run on seven public projects (express 5.3.0, jsonwebtoken 9.0.3, node-forge 1.4.4, bcryptjs 3.0.3, request 2.88.2 from npm; Guava and Apache Commons Codec from GitHub, shallow clones). I reviewed every finding by hand; there are no independent labels, so this measures false positives only, not recall.

| Project | Findings | Verdict |
| --- | --- | --- |
| express, jsonwebtoken, bcryptjs | 0 | No weak crypto expected; not checked further |
| node-forge | 0 | Likely misses: it implements MD5, SHA-1 and DES itself rather than calling a library, which the call-based rules do not see |
| request | 2 | Both real uses of MD5 and SHA-1 (SHA-1 is required by OAuth 1.0, so it is a lead, not a defect) |
| Commons Codec | 32 | All in test files, asserting known MD2/MD5/SHA-1 digests; the library exists to provide them. Real but not useful. These are now reported with confidence "low" |
| Guava | 5 distinct (10 with the duplicate android tree) | All false positives: HTTP header names (`Sec-Token-Binding`) and a class name (`sun.misc.SharedSecrets`) assigned to constants with "secret" or "token" in the name |

Fix made: values shaped like an HTTP header name or a qualified Java class name are no longer treated as secrets, and findings in test files get confidence "low". Both Guava cases were added to the held-out Java sample. After the fix Guava reports 0 findings.

Limits: seven projects is a small sample, the fix was made after seeing these results (so they are no longer a fair test of the fix), and recall on real code is still unmeasured.
