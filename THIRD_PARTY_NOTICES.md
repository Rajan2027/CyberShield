# Third-party notices

CyberShield is proprietary (see `LICENSE`). It uses the open-source components below under their own licenses. Versions and licenses were read from the package metadata installed in the development environment on 2026-12-09; confirm them again before each release (for example with `pip-licenses`).

## Python dependencies

| Package | License | Notes |
| --- | --- | --- |
| fastapi | MIT | |
| uvicorn | BSD-3-Clause | |
| python-multipart | Apache-2.0 | |
| cryptography | Apache-2.0 OR BSD-3-Clause | |
| bcrypt | Apache-2.0 | |
| pillow | MIT-CMU | |
| tree-sitter, tree-sitter-javascript, tree-sitter-typescript, tree-sitter-java | MIT | |
| SQLAlchemy | MIT | |
| alembic | MIT | |
| pydantic | MIT | |
| python-dotenv | BSD-3-Clause | |
| httpx | BSD-3-Clause | |
| keyring | MIT | |
| segno | BSD-3-Clause | QR code for two-factor setup; license from the package metadata classifier, verify the text |
| psycopg, psycopg-binary | LGPL-3.0-only | See below |
| pywebview (desktop app only) | BSD-3-Clause | Not installed in the development environment; license taken from the project's published information, so verify it |
| PyInstaller (build tool, desktop app only) | GPL-2.0-or-later with an exception for distributing non-free programs | Its license permits distributing proprietary programs built with it; verify the current wording |

### LGPL component (psycopg)

psycopg is licensed under the LGPL-3.0. It is used unmodified as a separate library. If you ship the Windows desktop build, which bundles it, you must also: include the LGPL-3.0 text (shipped as `licenses/psycopg-LGPL-3.0.txt` and copied next to the exe by the Windows build), say that psycopg is used, and let users replace it with their own version (the one-folder PyInstaller build keeps it as a separate file, which supports this). A lawyer should confirm the exact obligations for your distribution. If you never ship the desktop build and only run the server yourself, these distribution duties do not arise.

## Vendored tools (`backend/vendor/`)

These tools are part of the repository: `crack`, `crypto_misuse_detector`, `cryptolab`, `ctfset`, `logsift`, `netscan`, `phishnet`, `trafficwatch`, `vulnlab`.

**No license or copyright files were found in them, and this package does not record where they came from.** Before releasing CyberShield under the proprietary license, confirm for each tool that you wrote it or that you hold the right to use and relicense it. If any tool came from someone else's open-source project, add its name, copyright line and license text here and keep its original license file next to it.

## Front end

The front end is plain JavaScript and CSS written for this project. It loads no third-party scripts, fonts or icon sets. The icons are an inline SVG sprite drawn for the project.
