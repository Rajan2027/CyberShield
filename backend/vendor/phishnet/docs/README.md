# phishnet

A small local phishing-email analyzer: parses a `.eml` file and produces a weighted
risk score plus a plain-language verdict, based on a handful of well-known phishing
indicators. **No network access anywhere** - no DNS lookups, no fetching linked
pages, no live reputation/threat-intel checks. Everything is parsed from the file
itself with Python's standard library `email` module.

## Install

```bash
cd phishnet
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

No third-party dependencies.

## Quick start

```bash
# Generate the bundled sample emails (one crafted phishing attempt hitting every
# check, one clean benign newsletter - both entirely synthetic):
cd scripts && python3 gen_samples.py && cd ..

phishnet analyze samples/phishing_example.eml
phishnet analyze samples/benign_example.eml --json
```

Exit code is `2` for "likely phishing" (score 50+), `1` for "suspicious" (20-49),
`0` for "low risk" (under 20).

## What it checks

| Category | Indicator | Severity |
|---|---|---|
| Headers | From display name names a known brand, but the address isn't that brand's domain (or a subdomain of it) | high |
| Headers | From address domain is a close lookalike of a known brand's domain (`paypa1.com`, `paypal-secure-login.com`, ...) | high |
| Headers | SPF/DKIM/DMARC explicitly failed in `Authentication-Results` | high (fail) / medium (softfail) |
| Headers | Reply-To domain differs from the From domain | medium |
| Headers | Return-Path domain differs from the From domain | low (common with legitimate bulk mail too, so kept as a weak signal) |
| Links | Anchor text names one domain, the `href` actually points elsewhere ("masked link") | high |
| Links | Link domain is a lookalike of a known brand | high |
| Links | Link points to a raw IP address instead of a domain | medium |
| Links | Link uses a known URL shortener | low |
| Content | Pressure language (urgency, threats, credential requests, "too good to be true") - more categories stacked together score higher | low/medium/high |
| Attachments | Executable/script extension (`.exe`, `.js`, `.vbs`, ...) | high |
| Attachments | Double-extension trick (`invoice.pdf.exe`) | high |
| Attachments | Macro-enabled Office document (`.docm`, `.xlsm`, `.pptm`) | medium |

The bundled brand list (`phishnet/brands.py`) is a short, illustrative set of
commonly-impersonated companies - not a live brand-protection feed.

## Scoring

Each indicator contributes a fixed weight by severity (high=30, medium=15, low=5),
summed and capped at 100. See `phishnet/findings.py` (`SEVERITY_WEIGHT`) and
`phishnet/score.py` (`_verdict_for`) for the exact numbers - both are small,
documented constants meant to be adjusted, not a calibrated statistical model.

## Testing

```bash
pip install -e ".[dev]"
cd scripts && python3 gen_samples.py && cd ..
pytest -q
```

See `docs/TESTING.md` for coverage and the mutation checks run while building this.

## Known limitations

- No TCP/DNS-level verification of SPF/DKIM/DMARC - this tool only *reads* an
  already-present `Authentication-Results` header (added by whatever mail server
  received the message); if that header is missing, those checks simply produce no
  finding, since there's nothing to read.
- The lookalike-domain heuristic (`phishnet/brands.py`) is a simple
  substring/character-similarity check against ~15 bundled brands, not a full
  homograph/IDN-confusable detector and not a live typosquatting feed.
- The pressure-language scorer is a hand-picked phrase list, easily evaded by
  rewording - a real anti-phishing pipeline would pair this with sender reputation,
  attachment sandboxing, and link-destination analysis this tool doesn't attempt
  (since that would mean fetching URLs, which this tool deliberately never does).
