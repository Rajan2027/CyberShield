from crack.cracker import run_crack
from crack.hashers import Target, compute_hash


def target(label, password, algo="md5", salt=None):
    return Target(label=label, algo=algo, salt=salt, digest_hex=compute_hash(password, algo, salt))


def test_cracks_a_single_target_found_in_candidates():
    targets = [target("a", "dragon")]
    result, uncracked = run_crack(targets, iter(["cat", "dog", "dragon", "elephant"]))
    assert result.cracked == {"a": "dragon"}
    assert uncracked == []
    assert result.attempts == 3  # stops right after finding it, doesn't keep going


def test_candidate_not_present_leaves_target_uncracked():
    targets = [target("a", "dragon")]
    result, uncracked = run_crack(targets, iter(["cat", "dog"]))
    assert result.cracked == {}
    assert uncracked == ["a"]
    assert result.attempts == 2


def test_stops_as_soon_as_every_target_is_cracked_even_with_more_candidates_left():
    targets = [target("a", "cat"), target("b", "dog")]
    result, uncracked = run_crack(targets, iter(["cat", "dog", "elephant", "giraffe", "hippo"]))
    assert result.stopped_early is True
    assert result.attempts == 2  # never reaches "elephant" etc.
    assert set(result.cracked) == {"a", "b"}


def test_different_algorithms_are_each_checked_correctly():
    targets = [target("a", "cat", algo="md5"), target("b", "cat", algo="sha256")]
    result, uncracked = run_crack(targets, iter(["dog", "cat"]))
    assert result.cracked == {"a": "cat", "b": "cat"}


def test_salted_targets_require_the_right_salt():
    targets = [target("a", "cat", algo="sha256", salt="pepper")]
    # "cat" alone won't match (wrong salt used in the check), only the actual candidate matters
    # here, since run_crack always applies the target's OWN salt - this proves it does so
    # correctly rather than, say, ignoring salt.
    result, uncracked = run_crack(targets, iter(["dog", "cat", "elephant"]))
    assert result.cracked == {"a": "cat"}


def test_targets_sharing_the_same_algo_and_salt_are_grouped_but_checked_independently():
    targets = [target("a", "cat", algo="md5", salt="s1"), target("b", "dog", algo="md5", salt="s1")]
    result, uncracked = run_crack(targets, iter(["cat", "dog"]))
    assert result.cracked == {"a": "cat", "b": "dog"}


def test_max_attempts_caps_the_search_even_if_target_not_found():
    targets = [target("a", "needle")]
    candidates = (f"hay{i}" for i in range(1000))
    result, uncracked = run_crack(targets, candidates, max_attempts=50)
    assert result.attempts == 50
    assert uncracked == ["a"]


def test_empty_target_list_consumes_nothing():
    calls = []
    def gen():
        calls.append(1)
        yield "anything"
    result, uncracked = run_crack([], gen())
    assert result.attempts == 0
    assert calls == []  # generator never even advanced, since there's nothing to check


def test_duplicate_digests_across_labels_both_get_credited():
    """Two different users who happen to share the same password should both show as
    cracked by the one candidate that matches - this isn't a bug, it's how hashing works."""
    targets = [target("a", "dragon"), target("b", "dragon")]
    result, uncracked = run_crack(targets, iter(["dragon"]))
    assert result.cracked == {"a": "dragon", "b": "dragon"}
    assert result.attempts == 1
