"""Character-based features used by the optional DNS name models."""

from collections import Counter
from math import log2

FEATURES = (
    "length",
    "entropy",
    "numeric_ratio",
    "alpha_ratio",
    "subdomain_count",
    "special_char_count",
    "max_consecutive_consonants",
)


def calculate_entropy(value: str) -> float:
    if not value:
        return 0.0
    return -sum((count / len(value)) * log2(count / len(value))
                for count in Counter(value).values())


def extract_features(domain: str) -> dict[str, str | int | float]:
    """Return the fixed feature schema used by the trained models."""
    domain = str(domain).lower()
    numeric_count = sum(character.isdigit() for character in domain)
    alphabetic_count = sum(character.isalpha() for character in domain)
    max_consonants = current_consonants = 0
    consonants = "bcdfghjklmnpqrstvwxyz"

    for character in domain:
        if character in consonants:
            current_consonants += 1
            max_consonants = max(max_consonants, current_consonants)
        else:
            current_consonants = 0

    length = len(domain)
    return {
        "domain": domain,
        "length": length,
        "entropy": calculate_entropy(domain),
        "numeric_ratio": numeric_count / length if length else 0.0,
        "alpha_ratio": alphabetic_count / length if length else 0.0,
        "subdomain_count": domain.count("."),
        "special_char_count": length - numeric_count - alphabetic_count,
        "max_consecutive_consonants": max_consonants,
    }
