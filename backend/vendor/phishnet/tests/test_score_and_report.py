import json

from phishnet.findings import Indicator
from phishnet.report import to_json, to_text, sort_indicators
from phishnet.score import Analysis, _verdict_for


def _ind(severity):
    return Indicator(check="c", severity=severity, summary="s", evidence=["e"])


def test_verdict_bands():
    assert _verdict_for(0) == "low risk"
    assert _verdict_for(19) == "low risk"
    assert _verdict_for(20) == "suspicious - review carefully"
    assert _verdict_for(49) == "suspicious - review carefully"
    assert _verdict_for(50) == "likely phishing"
    assert _verdict_for(100) == "likely phishing"


def test_sort_indicators_orders_by_severity():
    low, high, medium = _ind("low"), _ind("high"), _ind("medium")
    assert sort_indicators([low, high, medium]) == [high, medium, low]


def test_to_text_no_indicators():
    analysis = Analysis(indicators=[], score=0, verdict="low risk")
    out = to_text(analysis)
    assert "No phishing indicators found" in out
    assert "0/100" in out


def test_to_text_includes_score_and_verdict():
    analysis = Analysis(indicators=[_ind("high")], score=30, verdict="suspicious - review carefully")
    out = to_text(analysis)
    assert "30/100" in out
    assert "suspicious - review carefully" in out
    assert "HIGH" in out


def test_to_json_round_trips():
    analysis = Analysis(indicators=[_ind("medium")], score=15, verdict="low risk")
    data = json.loads(to_json(analysis))
    assert data["score"] == 15
    assert data["indicator_count"] == 1
    assert data["indicators"][0]["severity"] == "medium"
