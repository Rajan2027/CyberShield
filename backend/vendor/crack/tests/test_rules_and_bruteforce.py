import pytest

from crack.bruteforce import generate, resolve_charset, total_candidates
from crack.rules import estimate_mutation_count, mutate


def test_mutate_includes_plain_and_case_variants():
    out = set(mutate("Dragon"))
    assert "Dragon" in out and "dragon" in out and "DRAGON" in out


def test_mutate_includes_leet_variant():
    out = set(mutate("password"))
    assert "p455w0rd" in out  # a->4, s->5, o->0 (every 's' is substituted, not just some)


def test_mutate_includes_common_suffix():
    out = set(mutate("dragon"))
    assert "dragon123" in out and "dragon2020" in out


def test_mutate_has_no_duplicates():
    out = list(mutate("cat"))
    assert len(out) == len(set(out))


def test_mutate_is_deterministic():
    assert list(mutate("tiger")) == list(mutate("tiger"))


def test_estimate_mutation_count_scales_linearly_with_word_count():
    assert estimate_mutation_count(10) == estimate_mutation_count(1) * 10


def test_resolve_charset_known_and_unknown():
    assert resolve_charset("digits") == "0123456789"
    with pytest.raises(ValueError):
        resolve_charset("nope")


def test_total_candidates_matches_brute_force_count():
    charset = resolve_charset("digits")
    total = total_candidates(charset, 1, 2)
    assert total == 10 + 100
    assert len(list(generate(charset, 1, 2))) == total


def test_generate_yields_shortest_first():
    results = list(generate("ab", 1, 2))
    assert results[:2] == ["a", "b"]  # length-1 candidates come before any length-2 one
    assert len(results[0]) == 1 and len(results[-1]) == 2


def test_generate_covers_every_combination_for_small_case():
    results = set(generate("ab", 1, 2))
    assert results == {"a", "b", "aa", "ab", "ba", "bb"}


def test_generate_rejects_bad_lengths():
    with pytest.raises(ValueError):
        list(generate("ab", 0, 2))
    with pytest.raises(ValueError):
        list(generate("ab", 3, 2))
