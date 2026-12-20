"""A transparent risk score. It adds up findings; it does not decide that a file is safe or hostile."""
from __future__ import annotations

POINTS = {"info": 0, "low": 1, "medium": 3, "high": 6, "critical": 10}
FACTOR = {"low": 0.5, "medium": 0.75, "high": 1.0}
CLASSES = (("critical", 12), ("high", 6), ("medium", 3), ("low", 1))

NOT_ESTABLISHED = (
    "This score does not show that the file is safe. It counts what these methods found. "
    "Hidden data can exist that none of them can see, and this version does not test the pixel or sample values."
)


def assess(findings: list[dict], parse_failed: bool) -> dict:
    contributions = []
    score = 0.0
    for f in findings:
        points = POINTS[f["severity"]] * FACTOR[f["confidence"]]
        if points:
            score += points
            contributions.append({"code": f["code"], "name": f["name"], "severity": f["severity"],
                                  "confidence": f["confidence"], "points": round(points, 2)})
    contributions.sort(key=lambda c: -c["points"])
    score = round(score, 2)
    if parse_failed and score < 3:
        label = "inconclusive"
        why = "The file could not be read completely, so the result is incomplete."
    else:
        label = next((name for name, floor in CLASSES if score >= floor), "informational")
        if label == "informational":
            why = "These methods found nothing that stands out. That is not the same as the file being clean."
        else:
            top = ", ".join(f"{c['name']} ({c['points']})" for c in contributions[:3])
            why = f"Score {score} from {len(contributions)} finding(s). Largest: {top}."
    return {"class": label, "score": score, "explanation": why, "not_established": NOT_ESTABLISHED,
            "contributions": contributions[:20]}
