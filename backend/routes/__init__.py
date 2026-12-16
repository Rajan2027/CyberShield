"""HTTP adapters for the bundled tools. Importing this package puts the vendored tool packages on sys.path.

The generic Flask ``app`` roots of CTFSet and VulnLab are deliberately not added (package-name collisions);
those two labs are catalogued, never mounted.
"""
from __future__ import annotations

import sys
from pathlib import Path

VENDOR_DIR = Path(__file__).resolve().parents[1] / "vendor"
for _name in ("crack", "cryptolab", "crypto_misuse_detector", "logsift", "netscan", "phishnet", "trafficwatch"):
    _root = str(VENDOR_DIR / _name)
    if _root not in sys.path:
        sys.path.insert(0, _root)
