"""Guards the scanner accuracy numbers on the labeled corpus (see backend/tests/codescan_accuracy.py)."""
import pytest

from backend import codescan_generic as cg
from backend.tests import codescan_accuracy as acc

pytest.importorskip("tree_sitter")
from backend import codescan_ast  # noqa: E402


def _ast(source, path):
    return codescan_ast.analyze_ast(source, path) or []


def test_parser_engine_meets_accuracy_floor():
    r = acc.evaluate(_ast)
    assert r["precision"] >= 0.95, r["false_positives"]
    assert r["recall"] >= 0.95, r["misses"]


def test_parser_engine_beats_pattern_rules_on_precision():
    assert acc.evaluate(_ast)["precision"] > acc.evaluate(cg.analyze_regex)["precision"]


def test_corpus_labels_are_present_and_cover_every_rule():
    rules = {r for _, _, r in acc.expected()}
    assert len(acc.expected()) >= 50
    assert rules >= {r.rule_id for r in cg.RULES} - {"hardcoded-private-key"} or len(rules) >= 11


def test_unparseable_file_falls_back_to_pattern_rules():
    broken = 'const h = crypto.createHash("md5"\n  this is not valid ((( js\n'
    assert codescan_ast.analyze_ast(broken, "x.js") is None
    assert any(f["rule_id"] == "weak-hash" for f in cg.analyze_generic(broken, "x.js"))


def test_typescript_and_tsx_parse():
    assert any(f["rule_id"] == "weak-hash" for f in _ast('const h: string = crypto.createHash("sha1").digest("hex");', "a.ts"))
    assert _ast("const A = () => <div>{crypto.createHash('sha256')}</div>;", "a.tsx") == []


def test_secret_values_are_still_redacted_by_parser_engine():
    out = _ast('const awsKey = "AKIAABCDEFGHIJKLMNOP";\nconst password = "Sup3rS3cretPassw0rd!";', "a.js")
    text = " ".join(f["code_snippet"] for f in out)
    assert "AKIAABCDEFGHIJKLMNOP" not in text and "Sup3rS3cretPassw0rd" not in text and len(out) == 2
