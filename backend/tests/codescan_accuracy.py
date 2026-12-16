"""Measure scanner accuracy on the labeled corpus in backend/tests/corpus/codescan.

A line ending in `// expect: rule-a, rule-b` must produce exactly those findings; every other line must produce none.
Run:  python -m backend.tests.codescan_accuracy
The corpus was written by the project author, so the numbers describe these samples, not real-world code.
"""
from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

CORPUS = Path(__file__).resolve().parent / "corpus" / "codescan"
EXPECT = re.compile(r"//\s*expect:\s*([a-z0-9,\s-]+)\s*$")


def expected() -> set[tuple[str, int, str]]:
    out = set()
    for path in sorted(CORPUS.iterdir()):
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            m = EXPECT.search(line)
            if m:
                out |= {(path.name, n, r.strip()) for r in m.group(1).split(",") if r.strip()}
    return out


def evaluate(engine) -> dict:
    want = expected()
    got = set()
    for path in sorted(CORPUS.iterdir()):
        for f in engine(path.read_text(encoding="utf-8"), path.name):
            got.add((path.name, f["line"], f["rule_id"]))
    per = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for item in got & want:
        per[item[2]]["tp"] += 1
    for item in got - want:
        per[item[2]]["fp"] += 1
    for item in want - got:
        per[item[2]]["fn"] += 1
    tp, fp, fn = (sum(v[k] for v in per.values()) for k in ("tp", "fp", "fn"))
    return {"per_rule": dict(per), "tp": tp, "fp": fp, "fn": fn,
            "precision": tp / (tp + fp) if tp + fp else 1.0, "recall": tp / (tp + fn) if tp + fn else 1.0,
            "false_positives": sorted(got - want), "misses": sorted(want - got)}


def main() -> None:
    from backend import codescan_generic as cg

    engines = {"pattern rules": cg.analyze_regex}
    try:
        from backend import codescan_ast

        engines["parser (tree-sitter)"] = lambda s, p: codescan_ast.analyze_ast(s, p) or []
    except ImportError:
        pass
    total = len(expected())
    print(f"corpus: {total} labeled findings")
    for name, engine in engines.items():
        r = evaluate(engine)
        print(f"\n{name}: precision {r['precision']:.0%}, recall {r['recall']:.0%}  (tp {r['tp']}, fp {r['fp']}, fn {r['fn']})")
        for rule, v in sorted(r["per_rule"].items()):
            print(f"  {rule:<28} tp {v['tp']:>2}  fp {v['fp']:>2}  fn {v['fn']:>2}")
        for item in r["false_positives"]:
            print("  FALSE POSITIVE", item)
        for item in r["misses"]:
            print("  MISSED        ", item)


if __name__ == "__main__":
    main()
