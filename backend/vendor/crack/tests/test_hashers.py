import hashlib
from pathlib import Path

import pytest

from crack.hashers import HashError, Target, compute_hash, identify, load_targets, parse_target_line


def test_compute_hash_matches_stdlib_md5():
    assert compute_hash("hello", "md5") == hashlib.md5(b"hello").hexdigest()


def test_compute_hash_matches_stdlib_sha256():
    assert compute_hash("hello", "sha256") == hashlib.sha256(b"hello").hexdigest()


def test_compute_hash_with_salt_prepends_salt():
    salted = compute_hash("hello", "sha256", salt="abc")
    assert salted == hashlib.sha256(b"abchello").hexdigest()
    assert salted != compute_hash("hello", "sha256")


def test_compute_hash_unsupported_algo_raises():
    with pytest.raises(HashError):
        compute_hash("hello", "sha3-256")


def test_identify_known_lengths():
    assert identify("a" * 32) == ["md5"]
    assert identify("a" * 40) == ["sha1"]
    assert "sha256" in identify("a" * 64)


def test_identify_rejects_non_hex():
    with pytest.raises(HashError):
        identify("not hex!!")


def test_identify_unknown_length_says_so():
    result = identify("ab" * 5)  # 10 hex chars - not any known digest length
    assert len(result) == 1 and "unknown" in result[0]


def test_parse_target_line_two_part():
    t = parse_target_line("md5:5f4dcc3b5aa765d61d8327deb882cf99", "x")
    assert t == Target("x", "md5", None, "5f4dcc3b5aa765d61d8327deb882cf99")


def test_parse_target_line_three_part_with_salt():
    digest = hashlib.sha256(b"saltpw").hexdigest()
    t = parse_target_line(f"sha256:salt:{digest}", "x")
    assert t.salt == "salt" and t.digest_hex == digest


def test_parse_target_line_wrong_length_for_algo_raises():
    with pytest.raises(HashError, match="should be"):
        parse_target_line("md5:deadbeef", "x")  # too short for md5


def test_parse_target_line_malformed_raises():
    with pytest.raises(HashError):
        parse_target_line("just-garbage-no-colon", "x")


def test_parse_target_line_unsupported_algo_raises():
    with pytest.raises(HashError, match="unsupported"):
        parse_target_line("whirlpool:" + "a" * 64, "x")


def _write(tmp_path: Path, content: str) -> str:
    p = tmp_path / "targets.hashes"
    p.write_text(content)
    return str(p)


def test_load_targets_unlabeled_lines_use_line_number(tmp_path):
    digest = hashlib.md5(b"x").hexdigest()
    path = _write(tmp_path, f"# comment\nmd5:{digest}\n\nmd5:{digest}\n")
    targets = load_targets(path)
    assert [t.label for t in targets] == ["2", "4"]  # comment and blank line don't count toward label


def test_load_targets_labeled_three_part_no_salt(tmp_path):
    digest = hashlib.md5(b"x").hexdigest()
    path = _write(tmp_path, f"alice:md5:{digest}\n")
    targets = load_targets(path)
    assert targets[0].label == "alice" and targets[0].salt is None


def test_load_targets_unlabeled_three_part_with_salt_is_not_mistaken_for_a_label(tmp_path):
    """This is the exact ambiguity the loader has to resolve: 3 colon-separated fields
    that are algo:salt:hash, not label:algo:hash - distinguished by the first field
    being a known algorithm name."""
    digest = hashlib.sha256(b"saltyx").hexdigest()
    path = _write(tmp_path, f"sha256:salty:{digest}\n")
    targets = load_targets(path)
    assert targets[0].algo == "sha256" and targets[0].salt == "salty"
    assert targets[0].label == "1"  # auto-labeled, NOT "sha256"


def test_load_targets_labeled_four_part_with_salt(tmp_path):
    digest = hashlib.sha256(b"saltyx").hexdigest()
    path = _write(tmp_path, f"bob:sha256:salty:{digest}\n")
    targets = load_targets(path)
    assert targets[0].label == "bob" and targets[0].salt == "salty" and targets[0].algo == "sha256"


def test_load_targets_missing_file_raises_oserror(tmp_path):
    with pytest.raises(OSError):
        load_targets(str(tmp_path / "nope.hashes"))
