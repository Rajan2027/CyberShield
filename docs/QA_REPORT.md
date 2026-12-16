# QA report (Round 11)

Date of last run: 2026-12-08. Everything under "Verified" was executed in the build environment (Linux, Python 3.13, headless Chrome) and passed. Everything under "Not verified" was not run, so treat it as unknown.

## Verified
| Check | Result |
| --- | --- |
| `python tools/run_all_tests.py` (10 suites) | 912 tests passed: backend 257, crack 77, cryptolab 302, crypto_misuse_detector 26, ctfset 8, logsift 47, netscan 58, phishnet 72, trafficwatch 41, vulnlab 24 |
| `ruff check .` | no findings |
| `bandit -r backend -ll` (excluding tests and vendored tools) | no medium or high findings |
| `backend/tests/test_design_rules.py` | 17 mechanical rules pass (no gradients, shadows or glyph icons; contrast of 14 token pairs at least 4.5; unique element ids; and others) |
| `tools/ui_audit.cjs` | 0 problems on all pages at 390, 820, 1280, 1440 px (text at least 14 px, targets at least 44 px, no overflow, one h1, no console errors) |
| `tools/ui_functional.cjs` | 22 pages, 31 open-buttons, 44 action buttons give visible feedback |
| End-to-end library flow | passes; its only console error is the deliberate 400 for an invalid cipher key |
| Production-mode browser run | wrong setup token rejected, first account created, tool call authorized, audit events listed, reload asks to sign in again, wrong and right password behave correctly |
| Key and signature interoperability with `openssl` 3.0.13 | RSA-PSS, ECDSA and Ed25519 signatures verify in both directions; RSA-OAEP decrypts in openssl; key fingerprints match (`test_pki_openssl.py`, 4 tests) |
| Alembic upgrade on an empty SQLite database | reaches revision `20261208_06` |
| Desktop launcher unit tests | pass |

| Production-mode two-factor run in a browser | account created, 2FA enabled, sign-in asked for a code, wrong code rejected, recovery code accepted, migration to `20261209_07` applied |
| CLI on sample files | exit codes 0, 1 and 2 behave as documented; SARIF output has the expected structure (not yet uploaded to a real GitHub repository) |

| Owner recovery in a browser | role change, temporary password (rejects under 12 characters, new password works) and two-factor reset all work from the Team table |

| Scanner accuracy on the labeled corpus | parser engine 100% precision and recall, pattern rules 83% and 77%; author-written samples, see `docs/SCANNER_ACCURACY.md` |

## Not verified
- Windows `.exe` build after the latest changes (last build was confirmed working by the user before Round 11).
- Screen reader behavior (NVDA, VoiceOver, TalkBack). Automated axe-core checks (0 violations) and a keyboard check of the sign-in dialog were done; see `docs/ACCESSIBILITY.md`.
- Load behavior and the full test suite on PostgreSQL. Migrations and the production-mode API with 2 to 3 workers were checked on PostgreSQL 16 (Round 13); only the audit chain was stress-tested.
- Docker image build.
- Real-world accuracy of the JavaScript and Java pattern rules and of the web check on third-party sites; they were tested on synthetic samples and local servers.
- Browsers other than Chrome.
- Scanner accuracy on real-world code bases (the corpus is small and written by the author).
- The Windows build with the new tree-sitter packages (the spec collects them, but it was not built).
- Authenticator apps (Google Authenticator, Authy and others): codes follow RFC 6238 and were tested against its vectors and in-app, not on a phone.
- The GitHub Actions example in `docs/CI.md` and SARIF upload to GitHub code scanning.
- Email authentication checks on real-world messages from many providers (tested on synthetic headers).
- Interoperability with GPG and with other openssl versions (verified against OpenSSL 3.0.13 only).

## Known limitations
- No LICENSE file; the license is the owner's decision.
- Forgot-password and invitations exist (see `docs/ACCOUNT_LINKS.md`) but email delivery was only tested with a mocked sender. Owners cannot reset people who also belong to another organization. Two-factor setup shows a QR code (decoded correctly by OpenCV from the browser canvas; not scanned by a real authenticator app) as well as the text key.
- Pattern-based scanning produces false positives and misses; findings carry a confidence level.
- Audit log is tamper-evident, not tamper-proof (see `docs/AUDIT_LOG.md`).
- Development and desktop modes do not force sign-in by design.

## Scoring
No numeric score is given. A score would need a rubric the project owner accepts, and the unverified items above would cap it. The list above is the evidence.
