# CyberShield Phase 4 validation

## Automated checks

- `python -m pytest -q backend/tests` — 44 passed.
- Combined backend + available vendor suites — 475 passed; 2 CTFSet Flask web tests could not initialize because Flask is not installed in this environment. One non-test `run_self_test.py` collection helper was excluded after it attempted a sibling import during pytest collection.
- `python -m compileall -q backend` — passed.
- `node --check frontend/app.js` — passed.
- `bash -n run_linux_mac.sh` — passed.
- Fresh SQLite Alembic upgrade to `20261124_03 (head)` — passed.
- `alembic check` — no new upgrade operations detected.

## Phase 4 delivered

- Agent-authenticated, nonce-protected outbound job claim endpoint.
- Atomic `issued` -> `claimed` transition.
- Agent-signed, bounded result submission and replay rejection.
- Job claim/completion timestamps and result persistence migration.
- CLI enrollment, status, input staging, one-shot processing and polling loop.
- Private key stored through OS credential store; no plaintext key-file fallback.
- TLS verification and no redirects/proxy environment trust in the agent HTTP client.
- Local allowlisted workers for Logsift, PhishNet and TrafficWatch.
- Local file staging by job UUID; remote job never provides a filesystem path.
- Only aggregate findings are sent to the control plane; staged input is removed after processing.

## Known limitations — do not treat this as production-certified

- Mutual TLS is not implemented; HTTPS server certificate validation plus Ed25519 application signatures are used.
- No OS-level CPU/memory isolation or hard worker kill timeout. Inputs are bounded to 10 MiB and parsers run in-process.
- `crypto.scan` and `netscan.scan` have no enabled runtime worker in this build.
- No cancellation protocol, lease recovery for abandoned `claimed` jobs, nonce retention cleanup, key rotation, signed auto-update, or PostgreSQL race testing.
- Agent deployment as a Windows service/systemd/launchd unit is documented but not provisioned automatically.
- OS credential-store backend availability is platform-dependent; agent enrollment fails closed if unavailable.
- The full vendor CTFSet Flask web tests and VulnLab live tests are not part of this phase's backend test command; install their isolated optional dependencies before running those suites.
