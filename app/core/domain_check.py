"""Checks the domain the user typed before we do anything with it.

Bad input is stopped here, so the rest of the code can trust the domain.
"""
import ipaddress
import re

# One label is the text between two dots, e.g. "mail" in mail.example.com.
LABEL_PATTERN = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?")

# Names that only exist inside private networks.
INTERNAL_ENDINGS = (".local", ".localhost", ".internal", ".lan", ".home.arpa")

# Endings shared by many owners. Scanning "com.az" would mean scanning thousands of companies.
PUBLIC_SUFFIXES = {
    "com.az", "net.az", "org.az", "gov.az", "edu.az", "info.az", "biz.az",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.tr", "gov.tr", "com.ru", "com.ua",
    "co.jp", "com.au", "com.br", "co.in",
}


def check_domain(text):
    """Clean the user's input.

    Returns (domain, None) when the input is a valid root domain,
    or (None, reason) when it is not.
    """
    if text is None or text.strip() == "":
        return None, "Enter a domain name."
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        return None, "Control characters are not allowed."

    domain = text.strip().lower().rstrip(".")

    if "://" in domain:
        return None, "Enter only the domain, without http:// or https://."
    if any(char in domain for char in "/?#@:\\ "):
        return None, "Paths, ports, spaces and @ are not allowed."
    if "*" in domain:
        return None, "Wildcards are not allowed."
    if not domain.isascii():
        return None, "Use the punycode form (xn--...) for international domains."
    if is_ip_address(domain):
        return None, "Enter a domain name, not an IP address."
    if len(domain) > 253:
        return None, "A domain can have at most 253 characters."

    labels = domain.split(".")
    if len(labels) < 2:
        return None, "A domain needs a name and a top-level domain, like example.com."
    for label in labels:
        problem = check_label(label)
        if problem:
            return None, problem
    if labels[-1].isdigit():
        return None, "The top-level domain cannot be numeric."
    # The dot in front makes "home.arpa" match ".home.arpa" too.
    if ("." + domain).endswith(INTERNAL_ENDINGS):
        return None, "Internal network names cannot be scanned."
    if domain in PUBLIC_SUFFIXES:
        return None, "This is a public suffix shared by many owners, not one organization's domain."
    return domain, None


def check_label(label):
    """Return a problem text for one label, or None if the label is fine."""
    if label == "":
        return "The domain has an empty part (two dots in a row)."
    if len(label) > 63:
        return "Each part of a domain can have at most 63 characters."
    if not LABEL_PATTERN.fullmatch(label):
        return "Use only letters, digits and hyphens; a part cannot start or end with a hyphen."
    return None


def is_ip_address(text):
    """True for texts like 192.0.2.10 or 2001:db8::1."""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


MAX_ALIASES = 5


def check_aliases(text, root_domain):
    """Other official domains of the same company, comma separated (e.g. 'kapital-pay.az, kb.az').

    Returns (list of domains, None) or (None, reason).
    """
    aliases = []
    for part in (text or "").split(","):
        if part.strip() == "":
            continue
        domain, problem = check_domain(part)
        if problem:
            return None, f"Alias '{part.strip()[:40]}': {problem}"
        if domain != root_domain and domain not in aliases:
            aliases.append(domain)
    if len(aliases) > MAX_ALIASES:
        return None, f"At most {MAX_ALIASES} alias domains."
    return aliases, None


def owner_of(hostname, root_domain, aliases):
    """OWNED (root domain or its subdomain), ALIAS (an approved alias) or None (someone else's)."""
    name = hostname.removeprefix("*.")
    if belongs_to(name, root_domain):
        return "OWNED"
    if any(belongs_to(name, alias) for alias in aliases):
        return "ALIAS"
    return None


def belongs_to(hostname, root_domain):
    """True for the root domain and its subdomains.

    mail.example.com belongs to example.com, but evil-example.com and
    example.com.evil.net do not.
    """
    return hostname == root_domain or hostname.endswith("." + root_domain)
