"""IDN conversion and similarity. Expected numbers come from docs/LOOKALIKE_RULES.md."""
import pytest

from app.brand.idn import is_mixed_script, to_ascii, to_unicode
from app.brand.similarity import damerau_levenshtein, label_similarity

CYRILLIC_A = "а"


def test_homograph_becomes_punycode_and_back():
    fake = f"kapit{CYRILLIC_A}l.az"
    assert to_ascii(fake) == "xn--kapitl-7nf.az"
    assert to_unicode("xn--kapitl-7nf.az") == fake
    assert to_ascii("KAPITAL.az") == "kapital.az"


def test_invalid_names_give_none():
    assert to_ascii("a" * 64 + ".az") is None


def test_mixed_script():
    assert is_mixed_script(f"kapit{CYRILLIC_A}l")
    assert not is_mixed_script("kapital")
    assert not is_mixed_script("кап")  # only Cyrillic


@pytest.mark.parametrize("candidate, expected", [
    ("kap1tal", 86), ("kapiital", 88), ("kaiptal", 86), ("kapital-secure", 50), ("kapital-az", 70), ("kapital", 100),
])
def test_similarity_table(candidate, expected):
    assert label_similarity("kapital", candidate) == expected


def test_swap_is_one_edit():
    assert damerau_levenshtein("kapital", "kaiptal") == 1
    assert damerau_levenshtein("", "abc") == 3
