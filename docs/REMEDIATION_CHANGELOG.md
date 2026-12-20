# Remediation changelog (audit follow-up)

Every change below maps to an audit finding ID. The original archive was not modified; this
tree is a working copy. Verification = `python tools/run_all_tests.py` (run it under
`TZ=UTC`, `TZ=Asia/Calcutta` and `TZ=America/New_York`).

| Finding | Change | Files |
|---|---|---|
| AR-01 | `backend/main.py` rebuilt from the Python 3.13 bytecode shipped in the archive (routes, limits and messages recovered from it) and aligned with the behaviour the test-suite expects. It was previously a copy of the crypto_misuse_detector CLI. | `backend/main.py` |
| AR-02 | In-process mounting of the intentionally vulnerable labs is not restored; `/api/vulnlab/catalog` reports `enabled: false`. | `backend/main.py` |
| DB-01 / TS-01 | Naive SQLite datetimes are pinned to UTC before comparison (`_as_utc`). | `control_plane/identity.py` |
| SEC-02 | Production controls are fail-closed: only an explicit dev value (`development`, `dev`, `local`, `test`, `testing`) relaxes them; typos count as production. | `control_plane/identity.py` |
| SEC-01 | In production, `/api/setup/bootstrap` requires `CYBERSHIELD_BOOTSTRAP_TOKEN` (24+ chars) in the `X-Bootstrap-Token` header. | `control_plane/identity.py` |
| SEC-03 | Failed logins are audited; per-account and per-IP throttling returns 429 with `Retry-After`. In-memory, per process. | `control_plane/identity.py` |
| AR-12 | Scan-target policy rejects 0.0.0.0, link-local (incl. 169.254.169.254, fe80::/10), reserved, multicast, documentation, CGNAT and IPv4-mapped equivalents. | `agent/policy.py` |
| AR-11 | Control-plane URL check uses `urlsplit` and an exact loopback host list (no prefix matching). | `agent/policy.py`, `client.py`, `cli.py` |
| SEC-04 | Job IDs must be canonical UUIDs before a staged file name is built. | `agent/worker.py` |
| DB-02 | SQLite connections enable `foreign_keys`, `busy_timeout` and WAL (file databases). | `control_plane/identity.py` |
| DB-03 | Relative SQLite URLs are anchored at the project root; Alembic `script_location` uses `%(here)s`. | `identity.py`, `migrations/env.py`, `alembic.ini` |
| TS-02 | `vulnlab.create_app(testing=True)` uses an isolated temporary database. | `vendor/vulnlab/app/__init__.py` |
| TS-03 | `tools/run_all_tests.py` runs each suite in its own process and directory. | `tools/run_all_tests.py` |
| TS-04 | `run_self_test.py` is no longer collected by pytest. | `vendor/crypto_misuse_detector/pytest.ini` |
| CQ | Removed shipped `__pycache__`/`.pyc`/`.pytest_cache`; restored exec bits on the two CTF ELF binaries. | tree |
| CI | GitHub Actions matrix: Python 3.12/3.13 x three time zones, plus `pip-audit`. | `.github/workflows/ci.yml` |

## Not addressed here (still open)

AR-04/AR-05 (dev signing key derivation, agent key pinning), API-01/API-02 (contract schemas vs.
implemented envelope), FA-01/FA-02 (role assignment, job/result read endpoints), UX-06..08
(frontend error rendering, status pill), job expiry column, structured logging and metrics.
The login throttle is process-local; use a shared store behind multiple workers.

## Round 2 (industry-level pass)
- Agent: signing-key pinning at enrollment, `repin`, `fingerprint`, directory staging, UUID job ids, URL/target policy, `netscan.scan` stays disabled (ENABLED_CAPABILITIES).
- Control plane: random persisted dev signing key, production requires `CYBERSHIELD_AGENT_SIGNING_KEY`; login throttling + audit; bootstrap token gate; member create/role-change endpoints; job list/read endpoints.
- Contracts: v1 schemas describe the implemented wire protocol and are tested against real traffic.
- API: security headers, strict CSP, JSON access log (no query strings/bodies), X-Request-ID; access logger now has its own stderr handler.
- Frontend: FastAPI 422 errors rendered readably; removed external Google Fonts import (CSP-blocked, local-first tool) in favour of system fonts; test asserts no third-party resources.
- Tests/quality: coverage added for netscan/crack/crypto_misuse_detector CLIs; ruff clean; CI matrix over TZ UTC/Calcutta/New_York + pip-audit.
- Open items: job expiry column, metrics/tracing, type checking, in-memory login throttle, no hybrid-plane UI, original top-level schemas remain design-only, backend/main.py was reconstructed from bytecode.

## Round 3 (closing the open items)
- Job expiry: `cs_agent_jobs.expires_at` (indexed, migration 20261127_04 backfills from the signed envelope); expired jobs are never claimed, late results get 409.
- Login throttle moved to `cs_login_failures` (hashed keys, migration 20261127_05): survives restarts, shared by workers.
- Metrics (`/metrics`, token-protected in production), validated `X-Request-ID`, W3C `traceparent` trace id in the access log.
- mypy (clean on control_plane, agent, metrics); CI gained static-analysis (ruff, mypy, bandit) and migration (`upgrade head` + `alembic check`) jobs.
- Control-plane UI (sign in, agents, enrollment token, issue job, jobs and signed results); token kept in memory only; rendered with textContent.
- Bug found by the browser test and fixed: `create_all` ran before the agent and login-failure models were imported, so a fresh dev database lacked those tables (500 on failed login). Now `ensure_dev_schema()` runs after all routers load; regression test added.
- Still open: `backend/main.py` is reconstructed from bytecode; original top-level schemas remain design-only; netscan.scan intentionally disabled; no agent revoke button in the UI; metrics are per process.

## Round 4 (delivery and operability)
- Dockerfile (non-root, healthcheck, migrations before start), hardened docker-compose (required secrets, read-only fs, cap_drop ALL, loopback port), .dockerignore, SECURITY.md, pre-commit, pyproject.toml (ruff rules and coverage gate, 85% minimum; measured 88% on control plane, agent, metrics).
- CI: coverage job. UI: agent revoke button. Tests guard the deployment files.
- Verified: compose config validates; production-mode boot (alembic upgrade, fail-closed auth, metrics token, bootstrap token, CSP, no Server header). NOT verified: the Docker image build itself (no Docker daemon in the audit environment) and PostgreSQL runs (SQLite only).

## Round 5 (Settings page)
- New `frontend/settings.js`: text size, animation (follows system by default), high contrast, start page (overview or last used), backend status check interval, saved-data viewer, export/import (validated, size-limited, whitelist-only), reset, clear-all, live workspace info, and a reference list of server-side environment controls.
- Version now comes from the backend (`APP_VERSION` 1.1.0) instead of a hardcoded 1.0.1 in the page, which disagreed with the API's 1.0.0.
- `hashchange` handling so editing the URL hash switches pages.
- Verified in headless Chrome: persistence across reload, deep link beats start-page preference, export content, rejected foreign and hostile import files, reset and clear, no CSP violations.

## Round 6 (direct email input)
- Email Intelligence can analyze an email pasted as raw source (Gmail "Show original", Outlook/Apple Mail source) via `POST /api/phishnet/analyze-text`; same analyzer as .eml upload, same 5 MB limit, validation of header-like content, CRLF normalization, temp file removed immediately. UI: Upload/Paste tabs, clipboard button, per-client how-to.
- Not built: direct Gmail account connection (Google OAuth). See notes below.
- Email link tab: recognizes Gmail, Outlook and Yahoo message links, opens them in the user's own browser tab (https only, noopener) and guides to the source copy; other links are explained, never fetched. Verified in headless Chrome: no external requests, no CSP violations.
- Paste tab: a bare email address is explained client-side; a 405 from an older server explains how to update (found when a user pasted an address against a server without the new route).

## Round 7 (Cryptography Lab: all techniques, unlimited keys)
- New technique library in the Cryptography Lab page (`frontend/cryptolib.js`): 98 techniques in 12 families, searchable by name or practical number; forms are built from `GET /api/cryptolab/catalog`; run with `POST /api/cryptolab/run` (32 MB body cap, 4 concurrent heavy runs, errors are 400 with a readable message).
- Classical: monoalphabetic (additive, multiplicative, affine, general, keyword, homophonic, random), polyalphabetic (Vigenère, Autokey, Beaufort, Running key, One-Time Pad, Gronsfeld, Trithemius, Porta, Alberti), polygraphic (Playfair, Hill any n×n up to 64, Four-Square, Two-Square, Bifid, Trifid), transposition (Rail Fence, Columnar, Double Columnar, Route, Myszkowski, Scytale, Disrupted, Grille), ADFGX/ADFGVX/VIC, Vernam, Nihilist, Bazeries, Chaocipher, Jefferson, Enigma M3.
- Modern (practicals 21–80): DES, 3DES, AES-128/192/256, Blowfish, Twofish (pure Python), RC4; ECB/CBC/CFB/OFB/CTR/GCM; RSA, ElGamal, Diffie-Hellman, ECC/ECIES, ECDH, ECDSA/DSA/RSA-PSS/Ed25519; MD5, SHA-1/2/3, BLAKE2, HMAC, CMAC, bcrypt, Argon2id, PBKDF2, HKDF, scrypt key store; X.509 generate/inspect/verify; TLS 1.2/1.3 handshake on in-memory pipes, loopback HTTPS, secure channel, file encrypt, chunked secure transfer, pcap analysis, sample script; frequency analysis, Caesar brute force, toy dictionary attack, avalanche, symmetric-vs-asymmetric timing, hash timing, LSB image steganography, password strength.
- "Unlimited keys" means no artificial cap: text keys and passphrases of any length (limit is the 1 MB field / 32 MB request), numeric keys of any number of digits, Hill n×n. Fixed-size algorithms (AES, DES, 3DES, Twofish, Blowfish range) derive their exact key from an unlimited passphrase via PBKDF2 (salt and settings are stored in the `cs1:` token). Honest ceilings for compute-bound settings: RSA 1024–8192 bits, textbook primes ≤1024 bits and numbers ≤4000 digits, PBKDF2 ≤5M iterations, Argon2 ≤256 MiB, bcrypt cost ≤16. Iteration counts inside pasted tokens are capped too.
- Verified against published vectors: Caesar, Affine, Vigenère, Autokey, Playfair, Hill, Rail Fence, Enigma, Chaocipher, FIPS-197 AES, Twofish (official 128/192/256 vectors), RC4, SHA-256/SHA-3/MD5/SHA-1, RFC 4231 HMAC, RFC 6070 PBKDF2, RFC 4493 CMAC. Browser test in headless Chrome (search, 20,000-character passphrase round trip, file encrypt and download, error display, hostile text rendered inert, mobile layout, no CSP violations).
- New dependencies: `bcrypt`, `pillow`; `cryptography` raised to >=44 (Argon2id). CI bandit gate covers the new lab modules.
- Limits to know: Alberti, Bazeries, VIC, Disrupted, Grille and Jefferson are educational variants of the historical systems, not museum-exact reproductions. Wireshark is not bundled (capture there, upload a `.pcap`; `.pcapng` must be re-saved as pcap). Practical numbers 1–20 (classical) were not available in my notes, so classical techniques are grouped by family instead of numbered. The new lab modules are outside the CI mypy scope (as are all vendored tools); they pass ruff and bandit.

## Round 8 (UI/UX redesign against the supplied design rules)
- New `DESIGN_SYSTEM.md` (single source of truth) and a rewritten, token-based `frontend/styles.css`: neutral paper background, one green accent, system font stacks only (sans + mono), body 16px, nothing under 14px, 44px minimum controls and nav items, visible 3px focus ring, drawer navigation at 1024px and below, dark theme via token overrides, reduced-motion respected. Removed gradients, glow, blur, orbits, floating badges and the fake console preview.
- Overview rewritten: plain description, live backend status from the existing health check, grouped list of the nine tools, authorization note. Removed invented statistics ("100% local-first", counts of "ways to work"), marketing copy and the hard-coded "v1.0.1" (version now comes from the backend).
- Semantics: skip link, `<nav>` landmark, `aria-current="page"` on the active item, labelled menu and refresh buttons, one `h1` per page with logical heading order, `#api-dot` state via `data-state` instead of JS-set colours, SVG favicon (removes a 404).
- Tooling: `tools/ui_audit.cjs` (Playwright; 14 pages x 390/820/1440 px: text size, 44px targets, horizontal overflow, gradients/blur, inline styles, h1 count, console errors) and `backend/tests/test_design_rules.py` (10 mechanical checks).
- Limits: the audit measures targets, size and overflow; the 14 token text/background pairs are checked for 4.5:1 in a test (computed, not rendered-pixel measurement), and no screen-reader testing was done. The Text size option "Small" now equals Default (16px is the floor). Individual page layouts keep their original structure; only styling and headings changed.
- Quality-control pass: results now carry `aria-live`; errors render as a distinct error state (`role="alert"`, "Could not complete this action: …") and busy buttons set `aria-busy`; contrast of all 14 token pairs is asserted in a test; audit extended to a 1280 px laptop width; new `tools/ui_functional.cjs` opens all 15 pages and 19 cross-links and clicks 29 action buttons with empty input (all finish, none silent, no script errors). No build step exists (static frontend), so there is no production build to run; assets are 4 JS files plus one CSS file (about 80 KB total), no images or web fonts.
- Project readiness: README now lists the 98-technique Cryptography Lab and the UI quality gates; added `Makefile`, `CONTRIBUTING.md` and a CI `ui` job (browser audit + functional smoke test; written and YAML-validated but not yet run on GitHub). `pip-audit -r requirements.txt` reported no known vulnerabilities when run here. Not done: no `LICENSE` file (the owner must choose one), the Docker image was not built here (no Docker in this environment).

## Round 9 (desktop app)
- `desktop/cybershield_desktop.py`: native-window launcher (pywebview) around the existing API; random free loopback port, per-user database and generated secrets (0600) in the OS app-data folder, Alembic migrations on start, clean shutdown, browser fallback, `--selftest`/`--headless` for testing. Runs in the same single-user local mode as `run_windows.bat` (production auth mode would reject the UI, which has no login screen).
- `desktop/cybershield.spec`, `requirements-desktop.txt`, `build_desktop_windows.bat`, `build_desktop.sh`; README "Desktop app" section; tests in `backend/tests/test_desktop_launcher.py`.
- Verified here: Linux PyInstaller build (~160 MB folder) starts, serves the UI and API, passes the 15-page functional smoke test with no console errors. NOT verified: the Windows `.exe` and macOS builds (PyInstaller cannot cross-build), and the native window itself (no display/GTK in this environment, so only the headless path ran). The app is unsigned.
- Windows packaging: `desktop/cybershield.ico`, icon wired into the spec and window, `build_desktop_windows.bat` now also produces `dist\CyberShield-Windows.zip`, new `.github/workflows/desktop-windows.yml` (build + exe smoke test + release upload; YAML-validated, not yet run). Windowed builds have no console, so the launcher now logs to `cybershield.log` instead of crashing on missing stdout/stderr (simulated here, not tested in a real Windows exe). No `.exe` could be produced in this Linux environment.

## Round 10 (30-pattern design audit)
- Audited all 16 views against the 30 patterns; report in `docs/DESIGN_AUDIT_30.md`. Changes: custom SVG icon sprite, off-white surfaces, no shadows or side stripes, no per-tool colours, tool directories as ruled lists, 2/4/6 px radius scale, skeleton loading states, no em dashes in the UI, new Privacy and terms page, CTF description Markdown fix, danger notice fix. Five new checks in `backend/tests/test_design_rules.py`.


## Round 11: four feature additions

- **Passive web security check** (`backend/webcheck.py`, `POST /api/webcheck`, Web Security page). One read-only GET: security headers, cookie flags, redirect to HTTPS, TLS version and certificate checks. Uses the existing target gate (public hosts need an authorization confirmation) and refuses link-local and multicast addresses. 11 tests.
- **JavaScript, TypeScript and Java scanning** (`backend/codescan_generic.py`). Pattern rules for hardcoded secrets and keys, MD5/SHA-1, ECB, DES/RC4, insecure random, disabled TLS verification, small RSA keys. Dispatch is by file extension on the existing scan endpoints (single file, multiple files, ZIP). Pattern rules are less precise than the Python AST scanner (findings are marked low or medium confidence). Secret values are redacted in snippets. 6 tests.
- **Reports and export** (`frontend/report.js`, Report page). "Add to report" on any result; export to HTML, Markdown, CSV, or print to PDF. CSV cells that start with `=`, `+`, `-`, `@` are neutralized; HTML export escapes all content. Items live in sessionStorage only.
- **Shared sign-in and tamper-evident audit log** (`backend/control_plane/audit_chain.py`, `docs/AUDIT_LOG.md`). The Control plane sign-in now applies to all pages, tool runs and exports are logged, and owners/admins can load events and verify the hash chain. 7 tests. Limits are listed in `docs/AUDIT_LOG.md`.
- Fixes found while verifying: id collision between the new Web Security page and the existing log analyzer (`web-run`, `web-result`), now guarded by `test_html_ids_are_unique`; report buttons no longer disabled when empty (the functional test requires visible feedback).
- **Sign-in screen** (`frontend/signin.js`, `GET /api/auth/config`). In production mode the UI shows a sign-in dialog before any tool can run (first-run account creation with the setup token on a new database); any 401 brings it back. Verified in a browser against a production-mode server: wrong setup token rejected, account created, tool call authorized, audit events listed, reload asks again, wrong password shows an error, correct password works.
- **Team management and password change** (Control plane page). Owners and admins add members with a role, the member list shows name, email and role, and everyone can change their own password (`POST /api/auth/change-password`: checks the current password, signs out all other sessions, audited). Role changes after creation are still API-only (`PATCH /api/organizations/{id}/members/{user_id}`). 2 tests.
- **Ten-module menu** matching the requested names. New pages: Hash Generator & Integrity Checker (file checksum check, two-file compare; the hash and digest-identify panels moved here from the password page), Cryptographic Attack Simulator (attack demos moved out of the cipher lab), Public Key Cryptography Toolkit and Digital Signature & Document Verification (new `backend/pki.py`, built on the `cryptography` package). Other pages were renamed. 10 new tests in `test_pki.py`.
- **Four professional additions.** (1) X.509 certificate reader in the Public Key Toolkit (subject, issuer, expiry, hostnames, weak signature or key, self-signed). (2) SPF/DKIM/DMARC results read from message headers with From-domain alignment checks, shown in the email analysis (`backend/email_auth.py`; offline, no DNS). (3) TOTP two-factor sign-in with eight one-time recovery codes (`backend/control_plane/totp.py`, migration `20261209_07`; secrets encrypted at rest, codes single-use, wrong codes throttled, tested against RFC 6238 vectors). (4) Command-line scanner with text, JSON and SARIF 2.1.0 output and a `--fail-on` threshold (`python -m backend.cli`, `docs/CI.md`). 37 new tests.
- **Owner recovery and role screen.** The Team table now lets owners change roles, set a temporary password and turn off a member's two-factor (`reset-password`, `reset-2fa` endpoints). Both sign the member out everywhere, are audited, and are refused for yourself and for anyone who belongs to another organization. 4 tests.
- **Parser-based JavaScript, TypeScript and Java scanning** (`backend/codescan_ast.py`, tree-sitter; pattern rules remain as fallback). New rule: RSA with PKCS#1 v1.5 padding. A labeled corpus and accuracy tool (`python -m backend.tests.codescan_accuracy`, `docs/SCANNER_ACCURACY.md`) show pattern rules at 83% precision and 77% recall and the parser at 100% and 100% on the project author's own samples (optimistic; see the doc). The pattern rules were also fixed to stop flagging `RSA/ECB/...` as ECB. New dependencies: tree-sitter and three grammars (added to `requirements.txt` and the desktop build spec). 6 new tests.

## Round 12 (license)

- Added `LICENSE` (proprietary, all rights reserved), `NOTICE` and `THIRD_PARTY_NOTICES.md`; added a README license section and a CONTRIBUTING ownership note.
- Open: the copyright holder name is a placeholder; the origin and licenses of the vendored tools under `backend/vendor/` are not recorded and must be confirmed by the owner; psycopg (LGPL-3.0) needs its license text shipped with the desktop build.

## Round 13 (PostgreSQL check)

- Ran all 7 migrations on PostgreSQL 16 and ran the production-mode API with 2 and 3 workers against it.
- Found and fixed a real bug: with several workers the audit chain forked (85 events, 63 distinct links) and verification failed. Writers now take a PostgreSQL advisory lock (`audit_chain._lock_chain`). After the fix, 3 workers and 80 parallel requests, repeated four times, verified clean.
- Added `backend/tests/test_audit_chain_postgres.py` (skipped unless `CYBERSHIELD_TEST_POSTGRES_URL` is set); it fails with the lock removed and passes with it.
- Not done: building the Docker image (no Docker daemon in the test environment) and running the rest of the test suite against PostgreSQL.

## Round 14 (invitations and password reset)

- New `backend/control_plane/account_links.py`, `backend/mailer.py`, migration `20261210_08`, `docs/ACCOUNT_LINKS.md`; sign-in screen gained "Forgot your password?", an invitation page and a reset page; Team panel gained "Invite by link", a pending-invitations list, revoke, and "Reset link" per member.
- Fixed while testing: the app's own router rewrote the address bar before the sign-in code could read `#invite=` / `#reset=` links; the token is now captured first. Non-admins no longer trigger 403 requests for the team list when they sign in.
- 18 new tests (`test_account_links.py`). Real browser run in production mode covered invite, accept, sign-in, forgot (no email), owner reset link, reused link and revoke.

## Round 15 (QR code, mail timing)

- Two-factor setup now shows a QR code, drawn on a canvas from a matrix produced by the optional `segno` package (added to requirements, the desktop spec and `THIRD_PARTY_NOTICES.md`). The text key is still shown. The code drawn in a real browser was decoded with OpenCV back to the exact `otpauth://` address.
- Reset emails are sent after the response, so mail-server delay no longer shows whether an account exists.

## Round 16 (accessibility pass)

- Added `tools/a11y_audit.cjs` (axe-core on every page, light and dark). First run: 13 violations, no contrast failures; now 0.
- Fixed: 12 panels that jumped from `h1` to `h3` (now `h2.panel-title`, same look); unlabeled category filter and search box on the directory page; sign-in dialog let Tab escape to the footer; focus fell back to the page body after sign-in.
- New `docs/ACCESSIBILITY.md` states what was and was not tested (no screen reader).

## Round 17 (training edition)

- Added eight guided lessons (`backend/lessons.py`) with per-student exercises checked on the server, progress storage (`cs_lesson_progress`, migration `20261211_09`), hints, a worked solution shown after a correct answer, a class progress view with CSV export for instructors, and a "Guided lessons" page and Overview shortcut.
- Fixed while testing: in production mode students with the Viewer role were refused when submitting an answer; lesson check and hint requests are now allowed for every class member (all other writes still need analyst or higher).
- Fixed from the accessibility audit: lesson buttons had an accessible name that dropped their visible text.
- `docs/TRAINING.md` holds the instructor guide, four-week syllabus, pilot checklist and feedback form.
- 12 new tests (`test_lessons.py`) and a real-browser run of the student and instructor flow in production mode.

## Rebuild of `backend/main.py` and `backend/cli.py` (2026-12-15)
- The archive held the wrong files: `backend/main.py` was the Crypto Misuse Detector CLI and `backend/cli.py` was a copy of the `crack` CLI.
- `backend/main.py` now holds the app, security headers and CSP, request ids, traceparent, access log, metrics, the production tenant gate, `tool.run` audit events and static delivery. Tool endpoints moved to `backend/routes/*` (password, cryptolab, codescan, pki, logsift, netscan, phishnet, trafficwatch, labs); `backend/scanning.py` is the scanner shared with `backend/cli.py` (`scan`, `webcheck`).
- Rebuilt from the tests, docs and vendored engine APIs. Response shapes not pinned by a test were chosen to fit the frontend and may differ from the original.
- Frontend: `.view` gets `scroll-margin-top` so the `#overview` fragment no longer scrolls the page under the sticky top bar on load.
- `data/agent-signing-dev.key` and `data/cybershield.db` are not included; they are created on demand.

## Settings page now shows real server state (2026-12-16)
- New read-only `GET /api/settings` (`backend/routes/platform.py`) reports live runtime, security controls (set or not set, never the value), database engine, enforced limits and enabled features. It needs sign-in in production like every other tool endpoint.
- The Settings page renders it with a loading state, an error state with retry, and a refresh button. The theme picker, compact spacing, text size, motion, contrast, start page, status polling and browser data export/import controls were removed; old `cybershield-theme`, `cybershield-compact` and `cybershield-prefs` values are cleared from the browser on load.
- Tests: `test_settings_api.py` added. `test_agent_client.py` skips the symlink test where Windows refuses symlinks, and `test_hardening.py` accepts Windows drive-letter SQLite URLs.

## CI fixes after the first GitHub run

| Problem | Fix | Where |
| --- | --- | --- |
| `alembic check` reported five tables as removed. `env.py` only imported identity and agents, so link tokens, TOTP, recovery codes, the audit chain and lesson progress were missing from the metadata. | Import every model module in `env.py`. | `backend/control_plane/migrations/env.py` |
| Logsift tests could not find `samples/auth.log` and `samples/access.log`. The `*.log` ignore rule kept them out of git. | Un-ignore the two sample logs. | `.gitignore` |
| CTFSet tests need the two challenge binaries to be executable, and the bit is lost when files move through zip or Windows. | Commit them with mode 100755 (`git update-index --chmod=+x`). | `backend/vendor/ctfset/challenges/*` |
| VulnLab and CTFSet suites need Flask and requests, which CI did not install. | Include the vendored dev requirements in `requirements-dev.txt`. | `requirements-dev.txt` |
| `vulnlab/app/__init__.py` held a copy of the challenge registry, so `create_app` did not exist. | Rebuilt the factory: temporary database for `testing=True`, `instance/vulnlab.db` otherwise, ten blueprints and the home page. | `backend/vendor/vulnlab/app/__init__.py` |

## Settings and exposure hardening

| Change | Where |
| --- | --- |
| `/api/settings` no longer returns the Python version, OS release, interpreter name, environment-variable names, database file name, size or host. | `backend/routes/platform.py` |
| In production `/api/settings` is limited to organization owners and admins (403 for analysts and viewers). | `backend/routes/platform.py` |
| In production `/docs`, `/redoc` and `/openapi.json` return 404 unless `CYBERSHIELD_ENABLE_DOCS=1`. | `backend/main.py` |
| In production `/api/health` returns only `{"status": "ok"}`; development still reports version and mounted labs. | `backend/main.py` |
| Local run scripts and the Makefile start uvicorn with `--no-server-header`. | `Makefile`, `run_linux_mac.sh`, `run_windows.bat` |
| The Settings page shows hints only, never environment-variable names; the UI copes with a health response that has no version. | `frontend/settings.js`, `frontend/app.js` |

## Steganography Studio

| Change | Where |
| --- | --- |
| New tool: hide a message or file in the low bits of a PNG, BMP or JPEG cover (saved as PNG), with 1, 2 or 4 bits per channel and an optional AES-256-GCM password (scrypt key). Extraction detects the bit depth. | `backend/stego.py`, `backend/routes/steganography.py` |
| Steganalysis: chi-square pairs test over growing windows, header detection and a low-bit plane view. It targets sequential low-bit hiding and is documented as inconclusive for other methods and small payloads. | `backend/stego.py` |
| Limits: 25 megapixels, 1 MiB payload, 10 MiB upload, password up to 1024 characters. Problems return 400, never 500. Names inside a hidden file cannot carry a path. | `backend/stego.py`, `backend/routes/steganography.py` |
| New page, navigation entry and directory card. | `frontend/index.html`, `frontend/stego.js`, `frontend/app.js`, `frontend/styles.css` |
| Tests: round trips at every bit depth, password and tamper checks, limits, detector behaviour on clean and hidden images, and the HTTP API. | `backend/tests/test_stego.py` |

## License and legal placeholders

| Change | Where |
| --- | --- |
| Copyright holder set to Rajan Kumar in `LICENSE` and `NOTICE`, the README and the in-app Privacy and terms page. Change the name in all four places if another person or organization should own the software. | `LICENSE`, `NOTICE`, `README.md`, `frontend/index.html` |
| The psycopg LGPL-3.0 text is now in the repository and the Windows build copies it, with `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES.md`, next to `CyberShield.exe`. | `licenses/`, `build_desktop_windows.bat`, `.github/workflows/desktop-windows.yml` |
| `build_desktop_windows.bat` zips with `tar`, which avoids the "file is being used by another process" error from `Compress-Archive`. | `build_desktop_windows.bat` |
| Still open: the origin and licenses of the tools under `backend/vendor/` need the owner's confirmation. | `THIRD_PARTY_NOTICES.md` |

## Release self-test

| Change | Where |
| --- | --- |
| `CyberShield.exe --selftest` now checks seven things: the bundled libraries import, the front-end files are present, health and settings answer, password strength, the code scanner on Python and JavaScript (tree-sitter), key generation, and a steganography round trip with a password. A missing library or data file fails the build before a release is published. | `desktop/cybershield_desktop.py` |
| The workflow prints the app log, because the windowed exe has no console. | `.github/workflows/desktop-windows.yml` |
| Tests run the self-test end to end and check that it fails loudly when the server is absent. | `backend/tests/test_desktop_launcher.py` |

## Windows installer

| Change | Where |
| --- | --- |
| `installer.iss` builds `CyberShield-Setup.exe` with Inno Setup: per-user install without an administrator prompt, Start Menu entry, optional desktop shortcut, license page, uninstaller that asks before deleting data. | `installer.iss` |
| The workflow publishes the zip first, then builds the installer, silently installs it, runs the self-test from the installed folder, uninstalls it and attaches `CyberShield-Setup.exe` to the release. A broken installer turns the run red but never blocks the zip. | `.github/workflows/desktop-windows.yml` |
| `build_desktop_windows.bat` builds the installer when Inno Setup is present. | `build_desktop_windows.bat` |
| Not yet run: the installer has not been compiled or run on Windows. The first tag build is its first test. | |

## Network Scanner, phase 1

| Change | Where |
| --- | --- |
| New module for authorized host discovery and TCP port scanning. Scope is enforced on the server: link-local, metadata, multicast, reserved and (by default) loopback addresses are refused, public addresses need an approved range, and production scans nothing until ranges are approved. | `backend/network_scanner/security.py` |
| Engine with five port states, a rate limit, cancel and a time limit. Banners are read passively and reduced to printable ASCII. | `backend/network_scanner/engine.py` |
| Background worker, scan state machine, progress saving, restart recovery and retention. | `backend/network_scanner/worker.py`, `models.py` |
| API under `/api/network`, with roles, organization isolation, quotas and an audit trail. | `backend/routes/network_scanner.py` |
| Migration `20261219_10` creates five tables. | `backend/control_plane/migrations/versions/` |
| Network Scanner page with scope display, a scope check, live progress, history, host and port tables. | `frontend/netscanner.js`, `index.html` |
| Settings page shows the scanner scope and limits. | `backend/routes/platform.py` |
| 142 tests: scope rules, SSRF and injection attempts, engine states against real sockets, cancel (direct and through the database), quotas, roles and tenant isolation. | `backend/tests/test_network_scanner_*.py` |
| Not built yet: TLS analysis, findings and risk scores, asset inventory, comparison, reports, schedules. See `docs/NETWORK_SCANNER.md`. | |

## Steganography Analyzer, phase 1

| Change | Where |
| --- | --- |
| New module that inspects PNG, JPEG, BMP, TIFF, WAV, MP3, FLAC, MP4, AVI and PDF files for appended, embedded and out-of-place data. It inspects only; the Steganography Studio still hides and reveals. | `backend/stego_forensics/` |
| Structure readers for all ten formats. Every loop is bounded and checks a deadline, and text from files is cleaned before display. | `parsers_image.py`, `parsers_media.py`, `parsers_pdf.py` |
| Validated signature carving. A signature alone is never reported, and hits inside compressed data are down-weighted. Nothing is extracted. | `carving.py` |
| Risk class with its arithmetic shown. Entropy is never a finding. Results never call a file clean. | `risk.py`, `entropy.py` |
| Files are stored encrypted (AES-256-GCM) under generated names, bound to their organization and id. Production needs `CYBERSHIELD_FORENSICS_KEY`. | `storage.py` |
| Analysis runs in a separate process that gets only the bytes, with a time limit, cancel, and a memory limit on Linux and macOS. | `isolation.py`, `runner.py` |
| Background worker, restart recovery, retention purge, quotas and an audit trail. | `worker.py`, `models.py` |
| API under `/api/forensics`, with roles (viewers never read raw bytes), organization isolation and cases with notes. | `backend/routes/forensics.py` |
| Shared tenant context extracted so both the scanner and the analyzer use the same rules. | `backend/routes/tenant_context.py` |
| Migration `20261219_11` creates six tables. | `backend/control_plane/migrations/versions/` |
| Analyzer page with upload progress, accessible tabs, findings with limits, structure and entropy chart, embedded content, hex viewer, search and cases. | `frontend/forensics.js`, `index.html` |
| Desktop app: the packaged exe runs the analysis process itself, and the self-test now proves it end to end. | `desktop/cybershield_desktop.py` |
| Settings page shows the analyzer limits and warns when the encryption key is missing. | `backend/routes/platform.py` |
| Search wildcards (`%`, `_`) are searched literally and no longer match every file. Found by a test. | `backend/routes/forensics.py` |
| 131 tests: ground-truth samples for every format, no findings on clean samples, 25 random-noise images with no false hits, fuzzing of every parser, hostile headers and a compression bomb, tamper and path tests for storage, real process isolation (kill, cancel, secrets, runaway output), roles, tenant isolation, quotas, retention and failure paths. | `backend/tests/test_forensics_*.py` |
| Not built yet: pixel and sample analysis, audio spectrograms, PDF object parsing, video frames, extraction, comparison and reports. See `docs/STEGANOGRAPHY_ANALYZER.md`. | |
