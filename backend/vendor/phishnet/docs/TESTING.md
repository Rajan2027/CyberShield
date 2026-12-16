# Testing

```bash
pip install -e ".[dev]"
cd scripts && python3 gen_samples.py && cd ..
pytest -q
```

72 tests, no mocking - real `.eml` bytes (built with Python's own `email.message`,
either inline per-test or via the bundled sample generator), parsed by this
project's own `email`-based loader, run through the real checks.

| File | Covers |
|---|---|
| `test_eml.py` (6) | header/body/attachment extraction from a real parsed message; Reply-To/Return-Path address parsing and their absence; Authentication-Results capture |
| `test_brands.py` (11) | the real brand domain and a real subdomain of it are never flagged; a same-label-different-TLD domain (`paypal.net`) is never flagged (this check is about impersonation via domain, not TLD choice); character-substitution (`paypa1.com`) and suffix-stacking (`paypal-secure-login.com`) lookalikes are both caught |
| `test_headers.py` (17) | every header check's positive case and its matching negative case (a real domain or real subdomain never flagged, same-domain Reply-To/Return-Path never flagged); SPF `fail` vs `softfail` get different severities; multiple simultaneous auth failures each produce their own finding |
| `test_links.py` (14) | HTML anchor-tag text/href pairing; masked links fire only when the anchor text actually *claims* a domain (plain "click here" text never does); a link to a real subdomain of what its text claims is not flagged; IP-literal and shortened links; duplicate lookalike links across multiple anchors collapse to one finding |
| `test_content.py` (6) | no pressure phrases → no finding; a single hit in one category → low; multiple hits in one category → medium; multiple *categories* stacked together → high (the core "combining tactics is a stronger signal" design); case-insensitive matching |
| `test_attachments.py` (8) | dangerous extensions, the double-extension trick pre-empting the plain dangerous-extension check, macro-enabled documents, ordinary files staying clean, and a filename with no extension at all not crashing the check |
| `test_score_and_report.py` (5) | verdict band boundaries (19/20 and 49/50, exactly where the cutoffs are); severity sorting; text/JSON formatting |
| `test_cli_and_samples.py` (5) | runs the real analyzer against the full generated phishing sample and asserts **exactly** the 9 crafted indicators fire, with a score of exactly 100 and verdict "likely phishing"; the benign sample produces zero indicators, score 0; the CLI's exit codes via real subprocess calls |

## Mutation checks

Three mutations were deliberately introduced, confirmed to fail tests, then
reverted:

| Mutation | Result |
|---|---|
| `brands.py`'s substring-match branch (`"brand" in label`) short-circuited to never match | 1 test failed |
| `headers.py`'s SPF fail/softfail severities swapped | 2 tests failed |
| `attachments.py`'s dangerous-extension set emptied | 5 tests failed (3 unit tests plus both end-to-end sample assertions, since the phishing sample's `.pdf.exe` attachment stopped contributing a finding) |

## Bugs/design decisions this process caught while building

- The header-level `from_domain_lookalike` check and the `display_name_brand_mismatch`
  check are intentionally independent and don't always both fire for the same spoof -
  confirmed by hand against the bundled phishing sample (`paypa1-support.com`): the
  display-name check fires (display name says "PayPal", domain isn't paypal.com),
  but the domain-only lookalike check does *not*, because `"paypa1-support"` isn't a
  close enough character-level match to `"paypal"` on its own. That's expected
  behavior given each check's narrower job, not a bug, and it's why both checks
  exist side by side rather than one replacing the other - the sample still ends up
  flagged either way, via the display-name check and the masked-link check.

## What isn't automated

- There's no test for a `.eml` with unusual/malformed MIME structure (e.g. a
  non-standard charset or a deeply nested multipart tree) - `load_eml` relies on
  the standard library's own `email.policy.default` parser for that robustness
  rather than reimplementing it.
