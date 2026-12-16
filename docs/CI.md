# Using CyberShield in CI

CyberShield includes a command-line scanner for source code. It needs Python 3.11 or newer and the project's
requirements (`pip install -r requirements.txt`). Exit code 0 means nothing at or above the threshold, 1 means
findings at or above it, 2 means a usage or input problem.

```bash
python -m backend.cli scan ./src --fail-on high                      # text report, fails the build on high or critical
python -m backend.cli scan ./src --format sarif --output cybershield.sarif --fail-on none
python -m backend.cli scan ./src --exclude tests --exclude fixtures  # skip folders by name
python -m backend.cli webcheck https://staging.example.com --authorized --fail-on medium
```

Python files use the AST scanner. JavaScript, TypeScript and Java use pattern rules, so expect some false positives;
findings carry a confidence level. Folders such as `.git`, `node_modules`, `venv`, `dist` and `build` are skipped.
Files over 1 MB are skipped and reported.

## GitHub Actions example

Save as `.github/workflows/cybershield.yml` in the repository you want to scan, and check CyberShield out next to it.

```yaml
name: cybershield
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          repository: YOUR-ORG/CyberShield   # where you host this project
          path: .cybershield
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install -r .cybershield/requirements.txt
      - run: python -m backend.cli scan "$GITHUB_WORKSPACE" --exclude .cybershield --format sarif --output "$GITHUB_WORKSPACE/cybershield.sarif" --fail-on none
        working-directory: .cybershield
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: cybershield.sarif }
```

This example has not been run against a real GitHub repository. Check paths and the `working-directory` for your layout.
Secret values are redacted in reports, but the file path and line number of each finding are included.
