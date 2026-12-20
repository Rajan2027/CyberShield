"""Run every phase-1 check on one file's bytes and return plain data."""
from __future__ import annotations

from backend.stego_forensics import carving, entropy, formats, parsers_image, parsers_media, parsers_pdf, risk
from backend.stego_forensics.common import ENGINE_VERSION, Analysis, AnalysisTimeout, Deadline, sha256

PARSERS = {
    "png": parsers_image.analyze_png, "jpeg": parsers_image.analyze_jpeg, "bmp": parsers_image.analyze_bmp,
    "tiff": parsers_image.analyze_tiff, "mp3": parsers_media.analyze_mp3, "flac": parsers_media.analyze_flac,
    "mp4": parsers_media.analyze_mp4, "pdf": parsers_pdf.analyze_pdf,
    "wav": lambda d, a: parsers_media.analyze_riff(d, a, "wav"), "avi": lambda d, a: parsers_media.analyze_riff(d, a, "avi"),
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
LIMITS = [
    "This version reads file structure, metadata and appended or embedded content. It does not test pixel or sample values, "
    "so hidden data written into them (for example least-significant-bit embedding) is not looked for yet.",
    "Entropy is shown for context only. Compressed and encrypted data both look random, so it is never treated as proof.",
]


def analyze_bytes(data: bytes, filename: str = "", seconds: float = 60.0) -> dict:
    deadline = Deadline(seconds)
    kind = formats.detect(data, filename)
    a = Analysis(len(data), deadline)
    result = {"engine_version": ENGINE_VERSION, "size": len(data), "sha256": sha256(data), "detected": kind,
              "completed": True, "timed_out": False}
    if not kind["supported"]:
        a.parse_failed = True
        a.add("file.unsupported", f"{kind['label']} files are not analyzed", "inconclusive", "info", "high", "type detection",
              f"The file starts like a {kind['label'].lower()}, which this version does not analyze.",
              "Nothing was checked, so there are no results to read.", "Use a tool made for that file type.")
    else:
        if not kind["extension_matches"]:
            a.add("file.extension_mismatch", "The file name does not match the content", "structural_anomaly", "low", "high",
                  "type detection", f"The name ends in .{kind['extension']}, but the content is {kind['label']}.",
                  "People rename files by mistake. Attackers rename files to avoid filters.",
                  "Treat the content type, not the name, as the truth.")
        try:
            PARSERS[kind["type"]](data, a)
            carving.carve(data, a, kind["type"])
            result["entropy_profile"] = entropy.profile(data, deadline)
        except AnalysisTimeout:
            result["timed_out"] = True
            result["completed"] = False
            a.parse_failed = True
            a.warn("The time limit was reached, so the analysis is partial.")
        except (IndexError, ValueError, OverflowError, MemoryError, ZeroDivisionError, TypeError, KeyError, AssertionError) as exc:
            a.parse_failed = True
            a.warn(f"The file could not be read completely ({exc.__class__.__name__}). It may be damaged or deliberately malformed.")
    for message in LIMITS:
        a.warn(message)
    findings = sorted((f.to_dict() for f in a.findings), key=lambda f: (SEV_ORDER[f["severity"]], f["offset"] or 0))
    regions = sorted(a.regions, key=lambda r: (r["start"], -r["length"]))
    result.update({
        "metadata": a.metadata, "regions": regions, "findings": findings, "embedded": a.embedded, "warnings": a.warnings,
        "parse_failed": a.parse_failed, "truncated": a.truncated, "risk": risk.assess(findings, a.parse_failed),
    })
    result.setdefault("entropy_profile", [])
    return result
