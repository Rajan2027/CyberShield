# Contributing

CyberShield is proprietary (see `LICENSE`). Changes are accepted only from people the copyright holder has authorized, and by contributing you agree that the holder owns the contribution.

1. `python -m venv .venv`, activate it, `pip install -r requirements.txt -r requirements-dev.txt`.
2. Make a focused change with tests. Backend tests live in `backend/tests` and each vendored tool's own `tests/`.
3. Before opening a pull request run `make test lint` (and `make ui` if you touched `frontend/`).
4. Frontend rules are in `DESIGN_SYSTEM.md`: tokens only, nothing under 14px, 44px targets, no inline styles or handlers, `textContent` rather than `innerHTML`. `backend/tests/test_design_rules.py` enforces the mechanical ones.
5. Security-sensitive changes (auth, signing, scanning limits) need a test that fails without the change. Never commit real secrets; use `.env.example` for new settings.
6. Do not add offensive functionality. Scanners stay bounded and require authorization confirmation for public targets.
7. Note user-visible changes in `docs/REMEDIATION_CHANGELOG.md`.
