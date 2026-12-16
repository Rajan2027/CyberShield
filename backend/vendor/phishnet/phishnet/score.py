"""Aggregates every check's indicators into a single weighted risk score and a
plain-language verdict. The weights and band cutoffs are simple, documented
constants (see docs/README.md) - this is a teaching-scale heuristic scorer, not a
calibrated statistical model.
"""
from __future__ import annotations

from dataclasses import dataclass

from .attachments import check_attachments
from .content import score_content
from .eml import Email
from .findings import Indicator, SEVERITY_WEIGHT
from .headers import run_header_checks
from .links import run_link_checks

MAX_SCORE = 100


@dataclass
class Analysis:
    indicators: list[Indicator]
    score: int
    verdict: str


def _verdict_for(score: int) -> str:
    if score >= 50:
        return "likely phishing"
    if score >= 20:
        return "suspicious - review carefully"
    return "low risk"


def analyze(email: Email) -> Analysis:
    indicators: list[Indicator] = []
    indicators += run_header_checks(email)
    indicators += run_link_checks(email)
    indicators += score_content(email)
    indicators += check_attachments(email)

    raw_score = sum(SEVERITY_WEIGHT[i.severity] for i in indicators)
    score = min(raw_score, MAX_SCORE)
    return Analysis(indicators=indicators, score=score, verdict=_verdict_for(score))
