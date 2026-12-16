from pathlib import Path

from crack.cracker import run_crack
from crack.generate import generate_practice_set, write_practice_set
from crack.hashers import load_targets
from crack.rules import mutate_wordlist
from crack.wordlist import load_wordlist


def test_load_wordlist_dedupes_and_skips_comments_and_blanks(tmp_path):
    p = tmp_path / "w.txt"
    p.write_text("cat\n# comment\n\ndog\ncat\n  \ncat\n")
    assert load_wordlist(str(p)) == ["cat", "dog"]


def test_load_wordlist_preserves_first_seen_order(tmp_path):
    p = tmp_path / "w.txt"
    p.write_text("zebra\napple\nzebra\nmango\n")
    assert load_wordlist(str(p)) == ["zebra", "apple", "mango"]


def test_load_wordlist_respects_max_words(tmp_path):
    p = tmp_path / "w.txt"
    p.write_text("\n".join(f"word{i}" for i in range(100)))
    assert len(load_wordlist(str(p), max_words=10)) == 10


def test_generate_practice_set_is_reproducible_with_a_seed(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("dragon\ntiger\nphoenix\n")
    a = generate_practice_set(str(wl), 5, algo="md5", seed=42)
    b = generate_practice_set(str(wl), 5, algo="md5", seed=42)
    assert a == b


def test_generate_practice_set_different_seeds_usually_differ(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("dragon\ntiger\nphoenix\nelephant\ngiraffe\nhippo\n")
    a = generate_practice_set(str(wl), 5, algo="md5", seed=1)
    b = generate_practice_set(str(wl), 5, algo="md5", seed=2)
    assert a != b


def test_generate_practice_set_empty_wordlist_raises(tmp_path):
    wl = tmp_path / "empty.txt"
    wl.write_text("# just a comment\n")
    import pytest
    with pytest.raises(ValueError):
        generate_practice_set(str(wl), 3)


def test_write_practice_set_round_trips_through_load_targets(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("dragon\ntiger\nphoenix\n")
    rows = generate_practice_set(str(wl), 4, algo="sha256", seed=7)
    hashes_path, answers_path = str(tmp_path / "h.txt"), str(tmp_path / "a.txt")
    write_practice_set(rows, "sha256", hashes_path, answers_path)

    targets = load_targets(hashes_path)
    assert len(targets) == 4
    assert {t.label for t in targets} == {f"user{i}" for i in range(1, 5)}
    for t, (_label, _password, _salt, digest) in zip(sorted(targets, key=lambda t: t.label),
                                                       sorted(rows, key=lambda r: r[0]), strict=True):
        assert t.digest_hex == digest


def test_write_practice_set_with_salt_round_trips(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("dragon\ntiger\n")
    rows = generate_practice_set(str(wl), 2, algo="md5", use_salt=True, seed=3)
    hashes_path, answers_path = str(tmp_path / "h.txt"), str(tmp_path / "a.txt")
    write_practice_set(rows, "md5", hashes_path, answers_path)
    targets = load_targets(hashes_path)
    assert all(t.salt is not None for t in targets)


def test_a_full_generated_practice_set_is_crackable_by_the_rules_attack(tmp_path):
    """End-to-end: a hash file this tool generates from mutated wordlist entries must
    actually be solvable by its own rules attack using the SAME base wordlist - this is
    the whole point of the lab, so it's worth proving as one integration test, not just
    trusting the unit tests for each piece add up correctly."""
    wl = Path(__file__).resolve().parent.parent / "wordlists" / "top500.txt"
    rows = generate_practice_set(str(wl), 8, algo="md5", seed=123)
    hashes_path, answers_path = str(tmp_path / "h.txt"), str(tmp_path / "a.txt")
    write_practice_set(rows, "md5", hashes_path, answers_path)

    targets = load_targets(hashes_path)
    words = load_wordlist(str(wl))
    result, uncracked = run_crack(targets, mutate_wordlist(words))
    assert uncracked == []
    answers = {label: password for label, password, _salt, _digest in rows}
    assert result.cracked == answers
