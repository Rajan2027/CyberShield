# VulnLab

A small, self-contained Flask app with ten real, working, **intentional** vulnerabilities,
for practicing offensive web-security techniques against a target you fully control.

## Rules (read this first)

- **Run it only on your own machine**, bound to `127.0.0.1`. The run script already does
  this; don't change the host to `0.0.0.0` and don't put it behind a public URL, a tunnel
  (ngrok etc.), or a shared network where someone else could reach it.
- **Don't point any scanner, fuzzer, or script you build against anything else** without
  explicit written permission from whoever owns it. Practicing against this app is fine
  because you own it; the same tool pointed at a site you don't control is a crime in
  most places, regardless of intent.
- All data in this app is synthetic (fake users, fake orders, fake "secrets"). The command
  injection and SSRF challenges execute real commands and make real local network
  requests on your machine - that's the point - but they're scoped to localhost.
- Nothing here is a real password vault, a real bank, or a real anything. Don't reuse any
  password you see in the source for an actual account.

## Setup

```bash
cd vulnlab
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

Then open <http://127.0.0.1:5000>.

## How to use it

Each challenge page shows a hint. Each challenge's Python file (`app/challenges/*.py`)
has a comment at the top explaining exactly what the bug is and what the fix would look
like - read it once you've either solved the challenge or gotten stuck, so you get the
satisfaction of finding it yourself first. `docs/SOLUTIONS.md` has exact, copy-pasteable
payloads for every challenge if you want a full walkthrough instead.

Capturing a challenge shows a flag in the format `VULNLAB{...}` on the page. There's no
scoreboard - the flag appearing is just confirmation you found it.

## Running the tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

`tests/test_challenges.py` proves each bug is exploitable exactly as documented, using
Flask's test client. `tests/test_live_challenges.py` does the same for command injection
and SSRF against a real running server (needed because those two make real OS/network
calls). These tests necessarily contain the solutions - don't read them before you've
tried the challenges yourself, if you want the full experience.

## What's intentionally NOT here

- No authentication hardening, rate limiting, or logging - this app is a target, not a
  reference for how to build a secure one. Each challenge's docstring says what the real
  fix looks like, but the surrounding app (sessions, cookies, error pages) isn't meant to
  be a security example either.
- No persistence beyond a local SQLite file (`instance/vulnlab.db`) - delete it and
  restart to reset all data to the seeded state.
