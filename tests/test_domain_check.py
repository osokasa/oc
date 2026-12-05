import pytest

from app.core.domain_check import belongs_to, check_aliases, check_domain, owner_of


@pytest.mark.parametrize("text, expected", [
    ("example.com", "example.com"),
    ("  Example.COM  ", "example.com"),
    ("example.com.", "example.com"),
    ("kapital.az", "kapital.az"),
    ("portal.northstar.co.uk", "portal.northstar.co.uk"),
    ("xn--kapitl-7nf.az", "xn--kapitl-7nf.az"),
    ("a-b.example", "a-b.example"),
])
def test_accepts_valid_domains(text, expected):
    assert check_domain(text) == (expected, None)


@pytest.mark.parametrize("text, words", [
    ("", "Enter a domain"),
    ("   ", "Enter a domain"),
    ("example.com\n", "Control characters"),
    ("https://example.com", "without http"),
    ("example.com/login", "Paths"),
    ("example.com:8443", "Paths"),
    ("user@example.com", "Paths"),
    ("exa mple.com", "Paths"),
    ("*.example.com", "Wildcards"),
    ("kapitаl.az", "punycode"),
    ("192.0.2.10", "not an IP"),
    ("169.254.169.254", "not an IP"),
    ("localhost", "top-level domain"),
    ("example..com", "empty part"),
    ("-example.com", "hyphen"),
    ("exa_mple.com", "hyphen"),
    ("example.123", "numeric"),
    ("a" * 64 + ".com", "63 characters"),
    ("a." * 127 + "com", "253 characters"),
    ("printer.local", "Internal"),
    ("router.home.arpa", "Internal"),
    ("com.az", "public suffix"),
])
def test_rejects_bad_input(text, words):
    domain, problem = check_domain(text)
    assert domain is None
    assert words in problem


def test_rejects_shell_and_html_characters():
    for text in ["example.com;rm -rf /", "example.com$(id)", "<script>.com", "a|b.com"]:
        domain, problem = check_domain(text)
        assert domain is None


def test_belongs_to_checks_whole_labels():
    assert belongs_to("example.com", "example.com")
    assert belongs_to("mail.example.com", "example.com")
    assert not belongs_to("evil-example.com", "example.com")
    assert not belongs_to("example.com.evil.net", "example.com")


def test_aliases_are_checked_one_by_one():
    assert check_aliases("kapital-pay.az, KB.az ,", "kapital.az") == (["kapital-pay.az", "kb.az"], None)
    assert check_aliases("", "kapital.az") == ([], None)
    aliases, problem = check_aliases("good.az, https://bad.az", "kapital.az")
    assert aliases is None and "bad.az" in problem


def test_owner_of():
    assert owner_of("www.kapital.az", "kapital.az", ["kapital-pay.az"]) == "OWNED"
    assert owner_of("*.pay.kapital-pay.az", "kapital.az", ["kapital-pay.az"]) == "ALIAS"
    assert owner_of("partner.vendor.az", "kapital.az", ["kapital-pay.az"]) is None
