# CyberShield customer-side agent (Phase 4)

The agent is an outbound-only Python process. It enrolls with a short-lived one-time token, stores its Ed25519 private key in the operating-system credential store through `keyring`, polls for signed jobs, verifies scope/signature/expiry locally, executes only explicitly registered offline capabilities, and submits bounded signed results.

## Install and enroll

From the repository root, install runtime requirements:

```bash
python -m pip install -r requirements.txt
python -m backend.agent.cli enroll --control-plane https://cybershield.example --token ONE_TIME_TOKEN --name "Branch Office Agent"
python -m backend.agent.cli status
```

For local development only, loopback HTTP is permitted:

```bash
python -m backend.agent.cli enroll --control-plane http://127.0.0.1:8000 --token ONE_TIME_TOKEN --name "Local Agent"
```

If no supported OS credential-store backend is available, enrollment fails closed and does not write the private key to a plaintext file. Configure Windows Credential Manager, macOS Keychain, or Linux Secret Service before enrolling.

## Input handling

The control plane never sends file paths or file contents. An operator stages a local file after receiving a job ID:

```bash
python -m backend.agent.cli stage --job-id JOB_UUID --file ./approved-auth.log
python -m backend.agent.cli run --once
```

The agent reads only `data_dir/inputs/<job-id>.input`. The remote job cannot select an arbitrary path. Inputs are limited to 10 MiB. Supported workers in this build are `logsift.analyze`, `phishnet.analyze`, and `trafficwatch.analyze`.

## Run as a service

```bash
python -m backend.agent.cli run --poll-seconds 10
```

Use the operating system's service manager (systemd, Windows Service wrapper, or launchd) to supervise this process. Run it as a dedicated unprivileged OS account with read access only to approved staged input files. Do not run as root/Administrator.

## Security boundaries and current limitations

- No shell, command, script, arbitrary Python, plugin loading, or remote path support.
- TLS certificate validation is enabled; non-loopback plaintext HTTP is refused. Mutual TLS is not implemented.
- Ed25519 signs heartbeats, requests, jobs and results. Job replay is constrained by signed expiry and single-claim server state; API request nonces are persisted server-side.
- Private keys are kept in an OS credential store. Agent config is permission-restricted on POSIX. A supported Windows credential backend is required; there is no plaintext fallback.
- Offline parser workers use bounded input sizes and bounded result counts. This release does not yet provide OS-level CPU/memory sandboxing or hard process-kill timeouts.
- `crypto.scan` and `netscan.scan` are not executable in this agent build and are rejected by the local capability allowlist, even though the control-plane contract knows their names.
- No automatic software updates, mTLS, key rotation, job cancellation, distributed lease recovery, or PostgreSQL concurrency certification yet.
