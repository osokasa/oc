"""International domain names (IDN).

A domain like "kapitаl.az" (with a Cyrillic "а") looks the same as the real
one, but DNS and certificates use its punycode form "xn--kapitl-7nf.az".
We keep both forms: punycode for lookups, Unicode for what a victim sees.
"""
import unicodedata


def to_ascii(domain):
    """Unicode domain -> punycode (xn--...). Returns None if the name is not valid."""
    try:
        return domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None


def to_unicode(domain):
    """Punycode domain -> how it looks in a browser."""
    try:
        return domain.encode("ascii").decode("idna")
    except UnicodeError:
        return domain


def script_of(char):
    """'LATIN', 'CYRILLIC', 'GREEK', ... taken from the official Unicode name of the letter."""
    return unicodedata.name(char, "UNKNOWN").split(" ")[0]


def is_mixed_script(label):
    """Latin letters mixed with Cyrillic or Greek letters in one label: the classic homograph trick."""
    scripts = {script_of(char) for char in label if char.isalpha()}
    return "LATIN" in scripts and ("CYRILLIC" in scripts or "GREEK" in scripts)
