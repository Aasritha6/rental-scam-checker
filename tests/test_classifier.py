from rental_scam_checker import classifier


def test_flags_scams_in_new_words():
    assert classifier.is_scam("Pay refundable 2500 for visiting pass, guard will not allow without pass")


def test_leaves_ordinary_messages_alone():
    assert not classifier.is_scam("Bro sent you the rent on GPay, please check and tell uncle")
    assert not classifier.is_scam("Rent is 22k, deposit 1 lakh, one month notice. Call me before you come.")
    assert not classifier.is_scam("")


def test_char_terms_match_scikit_learn():
    assert classifier.char_terms("ab") == [" a", "ab", "b ", " ab", "ab ", " ab "]
