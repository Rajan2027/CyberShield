# CyberShield — Local Security Research Workspace

CyberShield combines thirteen educational security tools behind a local FastAPI API and a static HTML/CSS/JavaScript frontend. The original module sources, tests, sample data and challenge materials remain under `backend/vendor/`.

## Main menu: thirteen security modules

| Menu entry | What it covers |
| --- | --- |
| Encryption & Decryption Lab | Classical and modern ciphers, 98-technique library |
| Hash Generator & Integrity Checker | Text and file hashes, checksum verification, two-file comparison, digest identification |
| Password Security Analyzer | Strength estimation and offline wordlist, rule and brute-force exercises |
| Cryptographic Attack Simulator | Break Caesar, Vigenere, XOR and substitution ciphers; padding-oracle and length-extension demonstrations on toy targets |
| Public Key Cryptography Toolkit | RSA, EC P-256 and Ed25519 key generation, key inspection and fingerprints, RSA-OAEP encrypt and decrypt |
| Steganography Studio | Hide a message or file in a PNG or BMP image (optional AES-256-GCM password), recover it, and test an image for hidden data with a chi-square pairs test and a low-bit view |
| Network Scanner | Authorized host discovery and TCP port scans that run in the background and are saved per organization. The server enforces the scan scope. See `docs/NETWORK_SCANNER.md`. |
| Steganography Analyzer | Forensic inspection of images, audio, video and PDFs for appended, embedded and out-of-place data. Files are stored encrypted and analyzed in a separate process, and nothing uploaded is ever run. Nothing found is never reported as clean. See `docs/STEGANOGRAPHY_ANALYZER.md`. |
| Digital Signature & Document Verification | Sign and verify documents (RSA-PSS, ECDSA, Ed25519) with a clear valid or invalid verdict |
| Network Security Analyzer | Authorized, bounded TCP connect scans |
| Web Security Scanner | Passive header, cookie, TLS and certificate check |
| Authentication & Access Control | Sign-in, team and roles, signed agent jobs, tamper-evident audit log |
| Email & Communication Security | Offline .eml phishing triage |

Command line: `python -m backend.cli scan ./src --fail-on high --format sarif` and `python -m backend.cli webcheck URL` (see `docs/CI.md`). Two-factor sign-in (authenticator app plus recovery codes) is under Authentication & Access Control.

Code Security, LogSift, Traffic Intelligence, CTF Arena and Vulnerability Lab sit under "More tools". Key generation, signing and decryption are refused in production mode so private keys never reach a shared server.

## Integrated modules

1. **Crack** — password strength estimation, digest generation/identification, offline dictionary/rule/brute-force exercises and practice-set generation.
2. **Cryptography Lab** — a searchable library of 98 techniques (classical ciphers, DES/3DES/AES/Blowfish/Twofish/RC4 with all modes, RSA/ElGamal/Diffie-Hellman/ECC, signatures, hashing, HMAC/PBKDF2/Argon2/bcrypt, certificates, network demonstrations) covering practicals 21–80, with no artificial key-length cap, plus cryptanalysis tools and toy-vulnerability demonstrations. Technique list: `GET /api/cryptolab/catalog`.
3. **Crypto Misuse Detector** — AST-based analysis of Python source, plus parser-based checks for JavaScript, TypeScript and Java (secrets, weak hashes and ciphers, ECB, RSA padding, insecure random, disabled TLS verification; see `docs/SCANNER_ACCURACY.md`); single files, multiple files and bounded ZIP archives.
4. **CTFSet** — challenge directory, briefs and downloadable assets. The optional Flask web challenges are not mounted by the main API.
5. **LogSift** — SSH authentication and web access log parsing/detection.
6. **NetScan** — bounded TCP connect scanning. The web adapter limits port count, host count, timeouts and worker concurrency, and disables active service probes.
7. **PhishNet** — offline `.eml` parsing and phishing-indicator analysis; it does not fetch links.
8. **TrafficWatch** — offline classic Ethernet PCAP parsing and traffic detections; no live capture.
9. **VulnLab** — deliberately vulnerable Flask training application. It is catalogued but not mounted or started by CyberShield.
10. **Web Security** — a passive, read-only check of one URL: security headers, cookie flags, HTTPS redirect, TLS and certificate. Public targets require an authorization confirmation.

Platform features: a **Report** page (collect results, export HTML/Markdown/CSV or print to PDF) and a hash-chained **audit log** with role-based access (see `docs/AUDIT_LOG.md`).

## Requirements

- Python 3.10 or newer (Python 3.12 is the recommended initial target).
- Windows, Linux or macOS.
- No Node.js installation is required for the static frontend.

## Windows quick start

1. Extract the project ZIP.
2. Open PowerShell or Command Prompt in the `CyberShield` directory.
3. Run `run_windows.bat`.
4. Open `http://127.0.0.1:8000`.
5. API documentation: `http://127.0.0.1:8000/docs`.

## Linux/macOS quick start

```bash
chmod +x run_linux_mac.sh
./run_linux_mac.sh
```

Then open `http://127.0.0.1:8000`. The launchers create a project-local `.venv`, install the main API requirements and bind Uvicorn to loopback only.

## Manual development setup

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Run the main API tests with:

```bash
python -m pytest
```

Vendor tests should be run package-by-package with that package's root added to `PYTHONPATH`. The package tests share filenames, so collecting every vendor test directory in one pytest invocation can cause pytest module-name collisions.

## Optional labs — isolation required

The main API intentionally does not start or mount either Flask lab. CTFSet's web challenges and VulnLab are separate services with separate dependencies and should not be imported into the main API process. Both contain deliberate vulnerabilities. VulnLab includes examples that can execute operating-system commands, read files or make outbound requests.

If you deliberately run either lab for training, use a disposable VM/container with no sensitive files or credentials, restrict outbound networking, bind only to `127.0.0.1`, and follow that module's own documentation. Install dependencies only from that module's own requirements file. Never deploy these services publicly.

The CTF reverse-engineering challenge binaries are Linux ELF files, not Windows executables. Use WSL or Linux for those specific exercises; their source files are included.

## Security boundaries and limitations

- The API and launcher are designed for local use. Do not change the bind address to `0.0.0.0` without designing authentication and a deployment security model first.
- Password/hash operations are offline exercises. General-purpose MD5/SHA hashes are not safe production password-storage schemes; use Argon2id, scrypt or bcrypt for real password storage.
- Password brute-force and multi-target workflows have server-side attempt and input limits.
- ZIP scanning reads Python source entries without extracting the archive to disk and applies compressed/expanded size and file-count limits.
- NetScan performs real TCP connections. Scan only systems you own or have explicit written permission to assess. The authorization checkbox is an operator acknowledgement, not proof of permission.
- PhishNet uses heuristic indicators. Message-supplied `Authentication-Results` is not independently verified; links are not fetched and attachment contents are not malware-scanned.
- TrafficWatch supports classic Ethernet PCAP with IPv4 TCP/UDP parsing. It does not support PCAPNG, IPv6, VLAN decoding, IP/TCP reassembly or live capture. PCAP evidence may contain credentials or private data.
- CTFSet/VulnLab are learning environments, not secure applications.
- Results are analysis aids, not proof of safety or compromise. This is not a certified enterprise security product.

## Project layout

```text
CyberShield/
├── backend/
│   ├── main.py                 # FastAPI application and adapters
│   ├── tests/                  # API integration tests
│   └── vendor/                 # Original security tool modules
├── frontend/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── requirements.txt            # Main API runtime dependencies
├── requirements-dev.txt        # Main API test dependencies
├── pytest.ini
├── run_windows.bat
├── run_linux_mac.sh
└── README.md
```

## Current scope

CyberShield now has foundational user accounts, organizations, role checks, sessions and identity audit events. It does not yet have cloud synchronization, persistent scan history, live packet capture, external threat-intelligence lookups, automated external exploitation, or the complete customer-side agent workflow. The frontend preferences affect appearance only; they do not change backend security controls.

## Hybrid enterprise architecture — Phases 1–3

The target deployment separates the central control plane from customer-side execution agents. Phases 1–3 establish the architecture, identity foundation and signed agent protocol:

- One-time first-owner bootstrap; public self-registration is disabled.
- User login, short-lived signed bearer tokens and server-side session revocation.
- Organization creation/listing and membership-aware organization endpoints.
- Owner/admin/analyst/viewer role checks and tenant membership checks.
- Production middleware that requires authentication and `X-Organization-ID` for legacy tool API routes; write operations require owner/admin/analyst.
- Audit events for bootstrap, login, logout and organization creation.
- SQLAlchemy persistence with a SQLite development default and PostgreSQL driver support.
- Alembic migrations for identity and agent protocol tables; production must run migrations explicitly before starting the API.
- One-time, short-lived agent enrollment tokens; Ed25519 agent public-key registration and signed heartbeat replay protection.
- Tenant-bound, expiring Ed25519-signed job envelopes and agent-side local capability policy validation.

### Identity configuration

Copy `.env.example` and configure the environment. In production, set `CYBERSHIELD_ENV=production`, a PostgreSQL `CYBERSHIELD_DATABASE_URL`, and a randomly generated `CYBERSHIELD_AUTH_SECRET` of at least 32 characters. Keep `CYBERSHIELD_AUTO_CREATE_SCHEMA=0`, then run `python -m alembic -c alembic.ini upgrade head` before starting the service. Do not use the development secret in a deployed environment.

The identity and agent APIs are documented in `backend/control_plane/README.md`; the local agent protocol is documented in `backend/agent/README.md`. Current identity and agent services are foundations, not a complete enterprise platform: MFA, OIDC/SSO, invitation workflows, password reset/email verification, distributed login throttling, refresh-token rotation, immutable external audit storage and PostgreSQL row-level security remain future work. The frontend has not yet been converted to an authenticated enterprise console; use the API directly for Phase 2 validation.

The agent protocol does not yet provide a long-running agent daemon, mutual TLS certificate issuance/rotation, secure private-key storage, outbound job polling, isolated workers, execution handlers, result ingestion or agent software updates. Production requires HTTPS and a managed `CYBERSHIELD_AGENT_SIGNING_KEY`.

See:

- [Architecture overview](docs/architecture/overview.md)
- [Threat model](docs/architecture/threat-model.md)
- [Data classification](docs/architecture/data-classification.md)
- [Deployment model](docs/architecture/deployment-model.md)
- [ADR-001: Hybrid control plane and agent](docs/architecture/decisions/ADR-001-hybrid-control-plane-agent.md)
- [Control-plane/agent contracts](contracts/control-plane-agent/)

Phase 1 defines the target design and message contracts; Phase 2 implements identity and tenant membership; Phase 3 implements agent enrollment, signed heartbeats and signed job envelopes. Actual job execution, result delivery, frontend authentication, MFA/SSO, distributed rate limiting, immutable external audit, PostgreSQL row-level security, mutual TLS and full production deployment remain outstanding.

## Hybrid customer agent (Phase 4)

CyberShield now includes an outbound-only customer agent runtime. See [`backend/agent/README.md`](backend/agent/README.md) for enrollment, OS credential-store setup, local input staging, and service operation. The runtime currently executes only local Logsift, PhishNet, and TrafficWatch analysis jobs. It does not accept shell commands or remote file paths. TLS is required except for loopback development; mTLS and OS-level worker sandboxing are not yet implemented.

For a new database, apply migrations with `python -m alembic -c alembic.ini upgrade head` after configuring `CYBERSHIELD_DATABASE_URL`.


## Production deployment

`docker compose up --build` starts PostgreSQL and the app in a hardened, production-shaped configuration
(non-root, read-only filesystem, no capabilities). Compose refuses to start until `POSTGRES_PASSWORD`,
`CYBERSHIELD_AUTH_SECRET`, `CYBERSHIELD_AGENT_SIGNING_KEY` and `CYBERSHIELD_BOOTSTRAP_TOKEN` are set.
Put a TLS-terminating reverse proxy in front. See `SECURITY.md` and `docs/OPERATIONS.md`.

## Interface and quality gates

The frontend is static HTML/CSS/JS served by the backend under a strict CSP (no inline scripts or styles). Design rules live in [DESIGN_SYSTEM.md](DESIGN_SYSTEM.md); change them there first.

```bash
python tools/run_all_tests.py                 # all 10 test suites
ruff check .                                  # lint
node tools/ui_audit.cjs http://localhost:8000/ ./shots   # 15 pages x 4 widths: text size, 44px targets, overflow, console errors
node tools/ui_functional.cjs http://localhost:8000/      # every nav item, cross-link and action button
```

The two `node` tools need Playwright and Chrome (`PLAYWRIGHT_MODULE`, `CHROME_PATH`); CI runs them in the `ui` job. A `Makefile` wraps the common commands (`make help`). See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/REMEDIATION_CHANGELOG.md](docs/REMEDIATION_CHANGELOG.md).

## Desktop app

CyberShield can run as a desktop application: a native window around the same local API.

```bash
pip install -r requirements-desktop.txt
python desktop/cybershield_desktop.py            # native window (falls back to your browser if none is available)
python desktop/cybershield_desktop.py --browser  # force the browser
```

Build a distributable folder with `build_desktop_windows.bat` (Windows) or `./build_desktop.sh` (macOS/Linux); the result is `dist/CyberShield/` (about 160 MB). PyInstaller builds only for the OS it runs on, so build on each target OS.

- The API listens on `127.0.0.1` on a random free port and stops when the window closes.
- The database and generated secrets are stored per user (Windows `%LOCALAPPDATA%\CyberShield`, macOS `~/Library/Application Support/CyberShield`, Linux `~/.local/share/CyberShield`), not in the install folder. Set `CYBERSHIELD_DESKTOP_HOME` to move them.
- It runs in single-user local mode (the same mode as `run_windows.bat`); it is not a multi-user production deployment.
- Windows uses the Edge WebView2 runtime (present on current Windows 10/11); Linux needs GTK/WebKit or Qt libraries for the native window, otherwise it opens your browser.
- The app is not code-signed, so Windows SmartScreen or macOS Gatekeeper will warn on first launch.

### Getting a Windows `.exe` to download

PyInstaller must run on Windows to produce an `.exe`. Two ways:

1. **On your PC:** run `build_desktop_windows.bat`. It creates `dist\CyberShield-Windows.zip`; unzip it anywhere and run `CyberShield.exe`.
2. **On GitHub:** push the project to a repository and run the *desktop-windows* workflow (Actions tab, "Run workflow"), or push a tag such as `v1.1.0`. The zip is attached to the run, and to a Release for tags. The workflow also smoke-tests the built exe.

If the window does not open, check `%LOCALAPPDATA%\CyberShield\cybershield.log`.

## Training edition

Eight guided lessons with per-student exercises and a class progress view for instructors. See [docs/TRAINING.md](docs/TRAINING.md).

## Windows installer

`build_desktop_windows.bat` makes `dist\CyberShield-Windows.zip` (unzip and run `CyberShield.exe`) and, when Inno Setup is installed, `dist\CyberShield-Setup.exe`, a setup wizard that installs for the current user, adds a Start Menu entry and an uninstaller, and keeps your data in `%LOCALAPPDATA%\CyberShield` unless you choose to delete it. Pushing a `v*` tag builds both on GitHub, installs the setup file on the runner, runs the self-test from the installed copy, uninstalls it and attaches both files to the release. The app is not code-signed, so Windows SmartScreen shows a warning the first time: choose More info, then Run anyway.

## License

CyberShield is proprietary software. Copyright (c) 2026 Rajan Kumar. The terms are in [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party components and their licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The Windows build ships `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md` and a `licenses` folder next to `CyberShield.exe`.
