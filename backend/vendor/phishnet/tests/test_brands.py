from phishnet.brands import find_lookalike, is_subdomain_of, registrable_label


def test_official_domain_is_not_a_lookalike():
    assert find_lookalike("paypal.com") is None


def test_real_subdomain_is_not_a_lookalike():
    assert find_lookalike("secure.paypal.com") is None


def test_character_substitution_lookalike_detected():
    hit = find_lookalike("paypa1.com")
    assert hit == ("paypal", "paypal.com")


def test_brand_name_with_suffix_lookalike_detected():
    hit = find_lookalike("paypal-secure-login.com")
    assert hit == ("paypal", "paypal.com")


def test_unrelated_domain_is_not_a_lookalike():
    assert find_lookalike("acmecorp.example") is None


def test_empty_domain_is_not_a_lookalike():
    assert find_lookalike("") is None


def test_same_label_different_tld_is_not_flagged():
    # This check is about impersonation via a different second-level domain, not
    # about which TLD a legitimately-named site chose.
    assert find_lookalike("paypal.net") is None


def test_is_subdomain_of_exact_match():
    assert is_subdomain_of("paypal.com", "paypal.com")


def test_is_subdomain_of_real_subdomain():
    assert is_subdomain_of("mail.paypal.com", "paypal.com")


def test_is_subdomain_of_rejects_lookalike():
    assert not is_subdomain_of("paypal.com.evil.com", "paypal.com")


def test_registrable_label_strips_www_and_tld():
    assert registrable_label("www.paypal.com") == "paypal"
    assert registrable_label("paypal.com") == "paypal"
