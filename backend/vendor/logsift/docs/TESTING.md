# Testing

```bash
pip install -e ".[dev]"
cd scripts && python3 gen_samples.py && cd ..
pytest -q
```

43 tests, no mocking - real parsing of real log text, real detector runs against both
hand-built event lists and the full generated sample log files.

| File | Covers |
|---|---|
| `test_parsers.py` (9) | auth-log line parsing for all three event types (incl. "Failed password for invalid user X" being classed as a failed attempt, not double-counted as invalid-user too); unparseable/blank lines are skipped, not fatal; Combined Log Format parsing incl. a `-` size field; query string splitting |
| `test_detectors.py` (24) | every rule's threshold boundary (fires exactly at the threshold, not below it), window boundaries (a burst spread outside the window never fires), and the specific "not this" cases that prove a rule isn't just alerting on everything (repeating one username isn't enumeration; the same IP reused isn't `account_from_many_ips`; failures *after* a success don't count toward `success_after_bruteforce`; a normal browser's UA doesn't match the scanner list; an ordinary search query doesn't look like injection) |
| `test_samples_end_to_end.py` (2) | runs the real detectors against the full generated sample logs and asserts **exactly** the four crafted auth scenarios and four crafted web scenarios fire - no more, no fewer - and that none of the benign traffic mixed in alongside them triggers anything |
| `test_report_and_cli.py` (8) | severity-then-time sorting; text and JSON report formatting; the CLI's exit codes (0/1/2 by highest severity present) via real subprocess calls; a benign-only pair of logs produces zero alerts end-to-end |

## Mutation checks

Three mutations were deliberately introduced, confirmed to fail tests, then reverted:

| Mutation | Result |
|---|---|
| Brute-force threshold check changed from `>=` to `>` (off-by-one) | 1 test failed |
| Injection-pattern matching short-circuited to always `False` | 4 tests failed |
| `success_after_bruteforce` stopped filtering prior failures by the lookback window | 1 test failed |

## Bugs these tests caught while building

- The SQL-injection detector missed a URL-encoded payload
  (`admin'+OR+'1'='1`, where `+` stands for a space) because the regex patterns
  expect decoded text - caught while sanity-checking the CLI against the sample
  logs by hand, before the automated test for it
  (`test_injection_attempt_detects_url_encoded_sqli`) was even written. Fixed by
  URL-decoding the request line with `urllib.parse.unquote_plus` before matching,
  which also fixes `%XX`-encoded payloads for free.

## What isn't automated

- The `--json` output's exact field set is checked for validity (`json.loads`
  succeeds, a couple of fields are present) but not exhaustively against every
  field name - the text report is the one eyeballed for formatting.
