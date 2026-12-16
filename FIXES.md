# CyberShield — Detailed repair log

This document describes the changes made to the extracted working copy. The original uploaded ZIP was not overwritten.

## 1. Backend entry point and imports

**File:** `backend/main.py`

- Replaced the incorrect Crypto Misuse Detector CLI entry point with the actual FastAPI application expected by the launch scripts and tests.
- Kept the original scanner CLI at `backend/vendor/crypto_misuse_detector/main.py`.
- Added explicit `sys.path` entries for the seven Python package roots used by the integrated engines. The generic Flask `app` package roots for CTFSet and VulnLab are deliberately excluded to avoid package-name collisions.
- Added the health and dashboard routes, correct API documentation at `/docs`, root frontend delivery and explicit static asset routes.

## 2. Password and hash APIs

**Files:** `backend/main.py`, `frontend/app.js`

- Implemented password strength, hash generation, digest identification, dictionary audit, rule-based audit, bounded brute force, practice-set generation and multi-target file audit.
- Validated algorithms and digest format before starting candidate work.
- Capped brute-force work at 100,000 candidates; limited hash-file targets to 100; bounded uploaded hash/wordlist sizes.
- Fixed multi-target parsing to use the original loader, which supports labeled and unlabeled target formats.
- Changed rule-attack candidate processing to a bounded iterator rather than materializing an unbounded mutation list.
- Removed the submitted password from the password-strength response so the API does not echo the secret back to the browser.
- Fixed the frontend so brute-force mode does not incorrectly require an unused wordlist file.
- Corrected the UI's stated brute-force maximum to 100,000 candidates.

## 3. CryptoLab

**File:** `backend/main.py`

- Added adapters for classical cipher operations, Caesar/Vigenère/XOR breaking, substitution, frequency analysis and pure-Python SHA-256.
- Added the padding-oracle demonstration entirely in-process using a fresh random key and IV.
- Added the length-extension demonstration using the vendor class's actual `tag()` method (the previous integration design incorrectly assumed a `sign()` method).
- Returned explicit educational warnings for the toy cryptographic constructions.

## 4. Cryptographic source scanning and uploads

**File:** `backend/main.py`

- Added inline source, multi-file and ZIP scanning plus the detector rule catalog.
- Enforced upload byte limits, Python file count limits and expanded archive size limits.
- ZIP entries are inspected in memory; the API does not extract user archives to the filesystem.
- Rejects invalid ZIPs, oversized archives, non-UTF-8 source files and unsafe archive member paths.

## 5. LogSift detection correctness

**File:** `backend/vendor/logsift/logsift/detectors.py`

- Replaced adjacent-gap burst chaining with bounded sliding windows. A sequence of events whose adjacent gaps are each below the threshold can no longer be treated as one arbitrarily long incident.
- Emits distinct window boundaries to avoid repeated identical alerts for a dense event burst while still considering overlapping qualifying windows.
- Correlates a successful login only with preceding failures for the same username and source IP, not failures against unrelated accounts from the same IP.
- Uses `total_seconds()` in alert duration calculations rather than the modulo-day `.seconds` property.
- Added regression tests for long chained bursts, overlapping qualifying windows and cross-account correlation.

## 6. NetScan safety and resource handling

**Files:** `backend/main.py`, `backend/vendor/netscan/netscan/targets.py`, `backend/vendor/netscan/netscan/scanner.py`

- Added server-side bounds for target count, ports per target, worker count and timeout.
- Added a bounded common-port preset for the frontend's `top` selection.
- Resolves a host once and scans the resulting IP, avoiding a second DNS lookup during the scan.
- Disables active service probes in the API adapter.
- Treats only RFC1918 private ranges and loopback as trusted private targets without explicit acknowledgement. Link-local addresses, including cloud metadata ranges, no longer count as trusted LAN targets.
- Ensures scanner sockets close in a `finally` block, including error paths.

## 7. PCAP parser hardening

**File:** `backend/vendor/trafficwatch/trafficwatch/pcap.py`

- Added file-byte and packet-count bounds.
- Validates classic PCAP version, Ethernet link type, snapshot length, timestamps and packet-record lengths.
- Rejects truncated record headers rather than silently ignoring trailing bytes.
- Validates IPv4 version/header/total length, skips fragmented IPv4 packets that are not reassembled, and validates TCP header offsets and UDP lengths before reading payloads.
- Added malformed-PCAP regression tests.

## 8. PhishNet, CTFSet and VulnLab adapters

**File:** `backend/main.py`

- Added bounded offline `.eml` analysis and classic PCAP upload adapters.
- Added CTF challenge listing, detail and safe asset-download routes. Challenge identifiers and asset paths are validated and resolved within the challenge directory.
- Added the VulnLab catalog with all ten expected challenge routes, but the vulnerable application itself remains disabled and is not imported or started by the main API.
- Kept the optional Flask CTF web service unmounted. It is not enabled by an environment-variable shortcut in this build.

## 9. Frontend and launchers

**Files:** `frontend/app.js`, `frontend/index.html`, `run_windows.bat`, `run_linux_mac.sh`

- Fixed fetch error parsing so the response body is read once.
- Corrected API docs links to `/docs`.
- Corrected lab-status messaging so the UI no longer instructs users to enable services the integrated API does not mount.
- Updated the UI version and brute-force limits.
- Rebuilt launch scripts to create/activate a local virtual environment, require Python 3.10+, install only the main API requirements and bind to `127.0.0.1`.

## 10. Dependency, test and documentation cleanup

**Files:** `requirements.txt`, `requirements-dev.txt`, `backend/vendor/ctfset/requirements.txt`, `backend/vendor/ctfset/requirements-dev.txt`, `pytest.ini`, `.gitignore`, `README.md`, `VALIDATION.md` and `backend/vendor/vulnlab/README_SECURITY.md`

- Removed Flask and Flask-SQLAlchemy from the main API requirements because the main process does not mount those services.
- Kept optional Flask dependencies in their respective isolated service requirements.
- Added pytest development dependencies and pytest root configuration so the default test command collects only the main API tests.
- Removed generated Python caches and the unused empty frontend package-lock file from the deliverable.
- Rewrote setup, security-boundary and validation documentation to match the actual integrated behavior.
- Restored executable mode on the two Linux ELF reverse-engineering challenge artifacts.

## 11. Deliberate limitations that remain

These are not silently described as fixed:

- VulnLab and the CTF web challenges intentionally contain exploitable weaknesses; changing those would defeat their training purpose. They are not mounted by the main API.
- PhishNet's sender authentication headers are not independently verified, attachment content is not malware-scanned, and URLs are not fetched.
- TrafficWatch is not a full packet dissector: no PCAPNG, IPv6, VLAN, TCP stream reassembly or IP fragment reassembly.
- Browser-based end-to-end testing and native Windows/macOS startup testing were not possible in this environment.
- CTFSet's two Flask web tests and VulnLab tests were not run because Flask/Flask-SQLAlchemy were unavailable and package installation could not reach the network.

## Hybrid enterprise Phase 2 additions

- Added `backend/control_plane/identity.py` with one-time owner bootstrap, password hashing, short-lived signed access tokens, revocable server-side sessions, organizations, memberships, RBAC and audit events.
- Added a production-mode tenant gate for the existing tool API surface. Production tool requests require a valid bearer session and `X-Organization-ID`; write operations require owner/admin/analyst membership.
- Added SQLAlchemy persistence, PostgreSQL driver support, `.env.example`, Alembic configuration and an initial migration. Automatic `create_all` is disabled in production; operators must apply reviewed migrations before startup.
- Added identity/tenant security tests, including bootstrap lockout, session revocation, membership denial, viewer role denial and production API gating.
- These changes are a foundation, not production sign-off. MFA, SSO, invitation lifecycle, distributed rate limiting, external immutable audit, PostgreSQL RLS, frontend authentication, customer agent enrollment and signed job execution remain outstanding.

## Hybrid enterprise Phase 3 additions — agent identity and signed job protocol

- Added `backend/control_plane/agents.py` with tenant-scoped agent registry, one-time enrollment tokens, signed heartbeat verification, agent revocation and signed job issuance.
- Enrollment tokens have a 5–60 minute lifetime, are returned once, are stored only as SHA-256 digests and are atomically consumed. Agent private keys are never uploaded; only the Ed25519 public key is registered.
- Heartbeats are signed with the agent Ed25519 key, have a 60-second timestamp window and use a unique `(agent_id, nonce)` database constraint to reject replay.
- Added control-plane Ed25519 job signing. Signed job envelopes bind agent ID, organization ID, capability, payload, issue/expiry times and a random nonce.
- Added `backend/agent/protocol.py` and `policy.py` for local signature, target, expiry, payload-size and typed-capability validation. No shell, arbitrary script, arbitrary URL or public-target scan capability is exposed.
- Added Alembic revision `20261124_02` for agents, enrollment tokens, request nonces and issued jobs. Migration environment imports agent models before metadata inspection.
- Added production requirement for `CYBERSHIELD_AGENT_SIGNING_KEY`; local development derives a repeatable non-production key from the development auth secret.
- Added API and protocol regression tests for enrollment replay, heartbeat signature and timestamp validation, nonce replay, tenant binding, signed job verification, job expiry, shell injection fields, public scan targets, revocation and production key configuration.

### Phase 3 limitations

This phase implements identity and signed protocol primitives, not a complete agent daemon. Mutual TLS certificate issuance/rotation, customer-side private-key storage, outbound job polling, worker isolation, execution handlers, result ingestion, update signing/rollout, signing-key rotation and operational nonce cleanup are not implemented. HTTPS is mandatory for production transport; Ed25519 signatures do not replace TLS. PostgreSQL concurrency behavior has not been exercised against a live PostgreSQL server.
