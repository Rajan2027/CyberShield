from crack.strength import _format_duration, estimate


def test_common_password_is_flagged():
    r = estimate("password")
    assert r.is_common_password is True
    assert any("common passwords" in n for n in r.notes)


def test_uncommon_long_password_is_not_flagged_common():
    r = estimate("Xk7#mQp2!vLw9Rz")
    assert r.is_common_password is False


def test_entropy_increases_with_length_for_same_charset():
    short = estimate("abc")
    long = estimate("abcdefgh")
    assert long.entropy_bits > short.entropy_bits


def test_entropy_increases_with_charset_diversity_at_same_length():
    lower_only = estimate("abcdefgh")
    mixed = estimate("aB3#defg")
    assert mixed.entropy_bits > lower_only.entropy_bits


def test_short_password_note_present_below_eight_chars():
    r = estimate("abc123")
    assert any("Shorter than 8" in n for n in r.notes)


def test_short_password_note_absent_at_eight_chars():
    r = estimate("abcdefg1")
    assert not any("Shorter than 8" in n for n in r.notes)


def test_all_lowercase_note_present_only_when_all_lowercase():
    assert any("lowercase" in n for n in estimate("alllowercase").notes)
    assert not any("lowercase" in n for n in estimate("MixedCase1").notes)


def test_empty_password_does_not_crash():
    r = estimate("")
    assert r.entropy_bits == 0.0
    assert r.length == 0


def test_crack_time_estimates_cover_every_configured_rate():
    r = estimate("hello")
    from crack.strength import HASH_RATES
    assert set(r.crack_time_estimates) == set(HASH_RATES)


def test_slower_hash_algorithm_gives_a_longer_estimated_crack_time():
    r = estimate("mediumlength1")
    # bcrypt is deliberately ~10 million times slower than md5 in HASH_RATES
    md5_est = r.crack_time_estimates["md5 (fast, GPU)"]
    bcrypt_est = r.crack_time_estimates["bcrypt (slow, by design)"]
    assert md5_est != bcrypt_est


def test_format_duration_pluralization():
    assert _format_duration(0.5) == "instantly"
    assert _format_duration(1) == "~1 second"
    assert _format_duration(2) == "~2 seconds"
    assert _format_duration(36525 * 86400 * 3) == "~3 centuries"  # not "centurys"
    assert _format_duration(36525 * 86400) == "~1 century"


def test_format_duration_rounding_and_pluralization_stay_consistent():
    """A value that's 1.9999 years must not render as '2 year' (singular) - the unit
    chosen must match the number actually displayed."""
    almost_two_years = 365.25 * 86400 * 1.9999
    result = _format_duration(almost_two_years)
    assert result == "~2 years"
