"""Entry point of the isolated analysis process.

Reads one JSON line (filename and time limit) and then the raw file from stdin, writes one JSON document to
stdout. It never opens files by name, never writes anything and never runs any of the content.
"""
from __future__ import annotations

import json
import sys

MAX_OUTPUT = 8 * 1024 * 1024


def _limit(seconds: float) -> None:
    try:
        import resource  # POSIX only
        resource.setrlimit(resource.RLIMIT_CPU, (int(seconds) + 5, int(seconds) + 10))
        resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass


def main() -> int:
    from backend.stego_forensics.analyze import analyze_bytes
    # A windowed (no-console) Windows build can have no sys.stdin or sys.stdout, but the pipes still exist as descriptors 0 and 1.
    stream = sys.stdin.buffer if sys.stdin is not None else open(0, "rb", closefd=False)  # noqa: SIM115
    out_stream = sys.stdout.buffer if sys.stdout is not None else open(1, "wb", closefd=False)  # noqa: SIM115
    header = json.loads(stream.readline())
    seconds = float(header.get("seconds", 60))
    _limit(seconds)
    data = stream.read()
    try:
        out = analyze_bytes(data, str(header.get("filename", "")), seconds)
        text = json.dumps({"ok": True, "result": out})
        if len(text) > MAX_OUTPUT:
            out["findings"] = out["findings"][:100]
            out["regions"] = out["regions"][:500]
            out["embedded"] = out["embedded"][:50]
            out["truncated"] = True
            text = json.dumps({"ok": True, "result": out})
    except Exception as exc:  # noqa: BLE001 - report the failure instead of crashing without a message
        text = json.dumps({"ok": False, "error": exc.__class__.__name__})
    out_stream.write(text.encode("utf-8"))
    out_stream.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
