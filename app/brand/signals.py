"""Extra warning signs for a lookalike candidate. Each one is a reason shown to the analyst."""
from app.brand.idn import is_mixed_script
from app.brand.variants import HOMOGLYPHS, LOCAL_AFFIX_WORDS

SUSPICIOUS_WORDS = ["secure", "login", "pay", "verify", "support", "online", "mobile"] + LOCAL_AFFIX_WORDS
COMMON_TLDS = ["com", "net", "org", "az"]
# Real words that often collide with brand names: similarity alone says little about them.
COMMON_WORDS = ["capital", "bank", "pay", "online", "mobile", "secure", "market", "group", "service", "cloud", "mail", "home"]

# Cyrillic/Greek letter -> the Latin letter it imitates (the reverse of HOMOGLYPHS).
LATIN_FOR = {glyph: latin for latin, glyphs in HOMOGLYPHS.items() for glyph in glyphs}
LOOK_ALIKE_TEXT = [("0", "o"), ("1", "l"), ("rn", "m"), ("vv", "w"), ("cl", "d")]


def skeleton(label):
    """How a label looks to a person: fake letters are replaced by the real ones."""
    text = "".join(LATIN_FOR.get(char, char) for char in label)
    for fake, real in LOOK_ALIKE_TEXT:
        text = text.replace(fake, real)
    return text


def brand_signals(brand_label, brand_suffix, label, suffix, ascii_domain):
    """All warning signs of one candidate, as readable texts."""
    signals = []
    for word in SUSPICIOUS_WORDS:
        if word in label.split("-"):
            signals.append(f"Keyword: {word}")
    if label != brand_label and brand_label in label:
        signals.append("Brand name inside a longer name")
    if label.count("-") > 2:
        signals.append("More than two hyphens")
    if "xn--" in ascii_domain:
        signals.append("Internationalized (punycode) domain")
    if is_mixed_script(label):
        signals.append("Mixed scripts in one label (Latin with Cyrillic or Greek)")
    if label != brand_label and skeleton(label) == skeleton(brand_label):
        signals.append("Looks identical to the brand name")
    if suffix not in COMMON_TLDS and suffix != brand_suffix:
        signals.append("Unusual top-level domain")
    if label in COMMON_WORDS:
        signals.append("Common word: may be unrelated to the brand")
    return signals
