"""Makes typosquatting variants of a brand name (docs/LOOKALIKE_RULES.md).

Everything happens locally: we never visit or resolve these names.
T1 substitution   kapital -> kap1tal        T5 hyphenation   kapital -> ka-pital
T2 insertion      kapital -> kappital       T6 affix         kapital -> kapital-giris
T3 deletion       kapital -> kapial         T7 homoglyph     kapital -> kapitаl (Cyrillic а)
T4 transposition  kapital -> kaiptal        T8 TLD variant   kapital.az -> kapital.com
T9 (brand as a subdomain of another domain, kapital.az.evil.com) is never made.
"""

# Characters that look alike in most fonts.
LOOKS_LIKE = {"l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"], "o": ["0"], "0": ["o"]}
LOOKS_LIKE_PAIRS = [("m", "rn"), ("rn", "m"), ("w", "vv"), ("vv", "w"), ("d", "cl"), ("cl", "d")]

# Latin letter -> Cyrillic or Greek letters that look the same.
HOMOGLYPHS = {
    "a": ["а"],            # Cyrillic а
    "c": ["с"],            # Cyrillic с
    "e": ["е"],            # Cyrillic е
    "i": ["і"],            # Cyrillic і
    "j": ["ј"],            # Cyrillic ј
    "o": ["о", "ο"],  # Cyrillic о, Greek ο
    "p": ["р"],            # Cyrillic р
    "s": ["ѕ"],            # Cyrillic ѕ
    "x": ["х"],            # Cyrillic х
    "y": ["у"],            # Cyrillic у
}

AFFIX_WORDS = ["secure", "login", "pay", "verify", "support", "online", "mobile", "my", "app"]
# Words phishers use in Azerbaijan and Turkey (giris = login, odenis = payment, randevu = appointment ...).
LOCAL_AFFIX_WORDS = ["giris", "odenis", "kabinet", "kart", "bonus", "randevu", "kargo", "destek"]
OTHER_TLDS = ["com", "net", "org", "az", "info", "co"]


def substitutions(label):
    """T1: replace a letter with one that looks alike (l -> 1, m -> rn ...)."""
    results = []
    for i, char in enumerate(label):
        for fake in LOOKS_LIKE.get(char, []):
            results.append(label[:i] + fake + label[i + 1:])
    for real, fake in LOOKS_LIKE_PAIRS:
        if real in label:
            results.append(label.replace(real, fake, 1))
    return results


def insertions(label):
    """Type one letter twice: kapital -> kkapital, kaapital, ..."""
    return [label[:i] + label[i] + label[i:] for i in range(len(label))]


def deletions(label):
    """T3: drop one letter."""
    return [label[:i] + label[i + 1:] for i in range(len(label))]


def transpositions(label):
    """Swap two neighbour letters."""
    return [label[:i] + label[i + 1] + label[i] + label[i + 2:] for i in range(len(label) - 1)]


def hyphenations(label):
    """T5: put a hyphen between two letters."""
    return [label[:i] + "-" + label[i:] for i in range(1, len(label))]


def affixes(label):
    """T6: add a word before or after the brand (login, pay, giris, kart ...)."""
    words = AFFIX_WORDS + LOCAL_AFFIX_WORDS
    return [f"{label}-{word}" for word in words] + [f"{word}-{label}" for word in words]


def homoglyphs(label):
    """T7: replace a Latin letter with a Cyrillic or Greek one that looks the same."""
    results = []
    for i, char in enumerate(label):
        for glyph in HOMOGLYPHS.get(char, []):
            results.append(label[:i] + glyph + label[i + 1:])
    return results


def generate_variants(label, suffix):
    """Return a list of (label, suffix, technique) for the brand label.suffix."""
    techniques = [
        ("T1 Character substitution", substitutions(label)),
        ("T2 Character insertion", insertions(label)),
        ("T3 Character deletion", deletions(label)),
        ("T4 Transposition", transpositions(label)),
        ("T5 Hyphenation", hyphenations(label)),
        ("T6 Affix", affixes(label)),
        ("T7 Unicode homoglyph", homoglyphs(label)),
    ]
    variants = []
    for technique, labels in techniques:
        for new_label in labels:
            if new_label != label:
                variants.append((new_label, suffix, technique))

    for tld in OTHER_TLDS:
        if tld != suffix:
            variants.append((label, tld, "T8 TLD variant"))
    # kapital.az -> kapital-az.com
    if suffix != "com":
        country = suffix.split(".")[0]
        variants.append((f"{label}-{country}", "com", "T6 Affix + T8 TLD variant"))
    return variants
