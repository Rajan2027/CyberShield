# VulnLab isolation warning

VulnLab intentionally contains exploitable SQL injection, XSS, IDOR, mass-assignment,
path traversal, command injection, SSRF, and weak-token examples. Its routes can execute
commands or make outbound HTTP requests. Never import its generic `app` package into the
CyberShield API process, never bind it to `0.0.0.0`, and never deploy it to a public host.

If you choose to run it for training, use a disposable VM/container with no sensitive
files, no cloud credentials, restricted outbound networking, and loopback-only port
publishing. Install only this folder's requirements in its own virtual environment.
The main CyberShield launcher does not start or mount VulnLab.
