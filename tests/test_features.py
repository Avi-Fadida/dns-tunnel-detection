import features


def test_feature_vector_is_finite_and_has_stable_schema():
    row = features.extract_features("Ab12.example.com")

    assert tuple(key for key in features.FEATURES if key not in row) == ()
    assert row["domain"] == "ab12.example.com"
    assert row["length"] == len("ab12.example.com")
    assert row["subdomain_count"] == 2
    assert 0 <= row["numeric_ratio"] <= 1
    assert 0 <= row["alpha_ratio"] <= 1


def test_entropy_is_zero_for_empty_input():
    assert features.calculate_entropy("") == 0


def test_entropy_is_zero_for_repeated_character_and_maximal_for_unique():
    assert features.calculate_entropy("aaaa") == 0
    assert features.calculate_entropy("abcd") == 2
