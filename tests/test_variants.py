from app.brand.signals import brand_signals, skeleton
from app.brand.variants import generate_variants


def names_by_technique(label="kapital", suffix="az"):
    result = {}
    for new_label, new_suffix, technique in generate_variants(label, suffix):
        result.setdefault(technique.split(" ")[0], set()).add(f"{new_label}.{new_suffix}")
    return result


def test_every_technique_makes_the_expected_examples():
    names = names_by_technique()
    assert "kap1tal.az" in names["T1"]
    assert "kappital.az" in names["T2"]
    assert "kapial.az" in names["T3"]
    assert "kaiptal.az" in names["T4"]
    assert "ka-pital.az" in names["T5"]
    assert "kapital-secure.az" in names["T6"]
    assert "kapitаl.az" in names["T7"]
    assert "kapital.com" in names["T8"]


def test_never_makes_the_brand_itself_or_t9():
    for label, suffix, _ in generate_variants("kapital", "az"):
        assert f"{label}.{suffix}" != "kapital.az"
        assert "." not in label  # T9 would be kapital.az.evil.com


def test_signals():
    signals = brand_signals("kapital", "az", "kapital-login", "az", "kapital-login.az")
    assert "Keyword: login" in signals
    assert "Brand name inside a longer name" in signals
    homograph = brand_signals("kapital", "az", "kapitаl", "az", "xn--kapitl-7nf.az")
    assert "Looks identical to the brand name" in homograph
    assert "Mixed scripts in one label (Latin with Cyrillic or Greek)" in homograph


def test_skeleton_turns_fake_letters_into_real_ones():
    assert skeleton("rnicr0soft") == "microsoft"
    assert skeleton("kapitаl") == "kapital"


def test_local_phishing_words_are_used():
    names = names_by_technique("zirvon", "az")
    assert {"zirvon-kargo.az", "giris-zirvon.az", "zirvon-odenis.az"} <= names["T6"]
    assert "Keyword: randevu" in brand_signals("selviaclinic", "az", "selviaclinic-randevu", "az", "selviaclinic-randevu.az")
