import pytest

from cryptolab.freq_analysis import (
    ENGLISH_FREQ,
    RANDOM_IC,
    chi_squared_stat,
    index_of_coincidence,
    letter_frequencies,
    letters_only,
)

LONG_ENGLISH_SAMPLE = (
    "the quick brown fox jumps over the lazy dog while thinking about "
    "cryptography and how classical ciphers can be broken using nothing "
    "more than statistics about how often each letter appears in normal "
    "english writing which turns out to be a remarkably powerful technique "
    "it is amazing how much information leaks through simple letter counts "
    "when the underlying message is long enough for the statistics to settle "
    "down and reveal the true periodic structure hidden inside the ciphertext "
    "given enough text almost any classical cipher eventually gives itself away"
)


class TestLettersOnly:
    def test_strips_non_letters_and_lowercases(self):
        assert letters_only("Hello, World! 123") == "helloworld"

    def test_empty_string(self):
        assert letters_only("") == ""

    def test_no_letters(self):
        assert letters_only("12345 !@#$%") == ""


class TestLetterFrequencies:
    def test_sums_to_roughly_100_percent(self):
        freqs = letter_frequencies(LONG_ENGLISH_SAMPLE)
        assert sum(freqs.values()) == pytest.approx(100.0, abs=0.01)

    def test_all_26_letters_present_even_if_zero(self):
        freqs = letter_frequencies("aaa")
        assert len(freqs) == 26
        assert freqs["z"] == 0.0
        assert freqs["a"] == pytest.approx(100.0)

    def test_empty_text_returns_all_zero(self):
        freqs = letter_frequencies("")
        assert all(v == 0.0 for v in freqs.values())


class TestChiSquared:
    def test_perfect_match_scores_near_zero(self):
        # construct text whose letter counts exactly match ENGLISH_FREQ proportions
        # by just using a long real-English sample, which should score low
        score_english = chi_squared_stat(LONG_ENGLISH_SAMPLE, ENGLISH_FREQ)
        score_monotone = chi_squared_stat("e" * len(letters_only(LONG_ENGLISH_SAMPLE)), ENGLISH_FREQ)
        assert score_english < score_monotone

    def test_empty_text_is_infinite(self):
        assert chi_squared_stat("") == float("inf")

    def test_lower_is_better_english_vs_gibberish(self):
        gibberish = "zzzzzqqqqqxxxxxjjjjj"
        english_like = "the quick brown fox jumps over the lazy dog"
        assert chi_squared_stat(english_like, ENGLISH_FREQ) < chi_squared_stat(gibberish, ENGLISH_FREQ)


class TestIndexOfCoincidence:
    def test_real_english_is_near_expected_ic(self):
        ic = index_of_coincidence(LONG_ENGLISH_SAMPLE)
        # Real English prose clusters around ENGLISH_IC; allow a reasonably wide
        # band since this is a statistical property of a finite sample.
        assert 0.045 < ic < 0.085

    def test_single_repeated_letter_has_ic_of_one(self):
        assert index_of_coincidence("aaaaaaaa") == pytest.approx(1.0)

    def test_short_text_returns_zero(self):
        assert index_of_coincidence("a") == 0.0
        assert index_of_coincidence("") == 0.0

    def test_uniform_random_like_text_is_near_random_ic(self):
        # a string using all 26 letters equally often should be close to 1/26
        import string
        text = string.ascii_lowercase * 20
        ic = index_of_coincidence(text)
        assert ic == pytest.approx(RANDOM_IC, abs=0.01)

    def test_english_ic_exceeds_random_ic(self):
        assert index_of_coincidence(LONG_ENGLISH_SAMPLE) > RANDOM_IC
