#!/usr/bin/env sh
# Build the desktop app for the current OS (macOS .app folder layout or Linux folder). Run from anywhere.
set -e
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-desktop.txt
pyinstaller desktop/cybershield.spec --noconfirm --distpath dist --workpath build
echo "Built: dist/CyberShield/CyberShield"
