# Testing

```bash
pip install -e ".[dev]"
pytest -q
```

58 tests, no mocking - real hashing, real files, real end-to-end cracking runs.

| File | Covers |
|---|---|
| `test_hashers.py` (17) | hash computation matches `hashlib` exactly (incl. salted); unsupported algorithms rejected; `identify()`'s length-based guessing, including an explicitly ambiguous/unknown length; hash-file parsing for all four line formats, **including the 2-vs-3-vs-4-field ambiguity** (is a 3-field line `label:algo:hash` or `algo:salt:hash`?) |
| `test_rules_and_bruteforce.py` (13) | mutation set includes case variants, the exact leetspeak substitution, and suffixes; no duplicate candidates; deterministic; brute-force generator covers every combination for a tiny case, shortest-first, and rejects bad length ranges; the estimate function's math |
| `test_cracker.py` (9) | stops immediately on a match (doesn't keep hashing); leaves a target uncracked if never found; stops the whole run once every target is cracked even with candidates left; different algorithms and different salts are each checked correctly (not just ignored); `max_attempts` caps a run; an empty target list does no work at all |
| `test_strength.py` (12) | common-password flagging; entropy rises with length and with charset diversity; the "shorter than 8" and "all lowercase" notes appear only when true; every configured hash-rate produces an estimate; duration formatting and **pluralization stays consistent with the rounded number actually shown** |
| `test_wordlist_and_generate.py` (9) | wordlist loading dedupes, skips comments/blanks, preserves order, respects a cap; `generate` is reproducible with a seed and differs across seeds; a full generated practice set **round-trips through the actual rules attack** - the one end-to-end test that proves the whole pipeline works together, not just each piece in isolation |

## Mutation checks

Three checks were deliberately broken, confirmed to fail tests, then reverted:

| Mutation | Result |
|---|---|
| Candidate hashing ignores the target's salt | 2 tests failed |
| Salt appended after the password instead of before (`password + salt`) | 1 test failed |
| Common-password check hardcoded to always return `False` | 1 test failed |

## Bugs these tests caught while building

- `run_crack` consumed one candidate from the generator even when there were zero
  targets to check, instead of returning immediately - caught by
  `test_empty_target_list_consumes_nothing`.
- `load_wordlist` only stripped trailing newline characters, not general whitespace, so
  a line containing only spaces survived as a "word" - caught by
  `test_load_wordlist_dedupes_and_skips_comments_and_blanks`.
- The crack-time duration formatter could round a value like 1.9999 years up to display
  "2" while still choosing the singular unit ("year"), producing "2 year" - caught by
  `test_format_duration_rounding_and_pluralization_stay_consistent`. The century plural
  was also wrong ("centurys").
- One of my own test's expectations was wrong, not the code: I assumed leetspeak would
  turn "password" into "p4ssw0rd", forgetting the rule maps every `s` to `5` too -
  the real output is "p455w0rd". Fixed the test, not the (correct) code.

## What isn't automated

The CLI's argument parsing and output formatting (`crack/cli.py`) are exercised by hand
(see the project README's quick start) rather than by a test file - the logic they call
into is fully covered, so these tests check wiring, not behavior that isn't tested
elsewhere.
