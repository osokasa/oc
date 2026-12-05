"""QA: every case in tests/data/domain_validation_cases.json against check_domain().

Some cases allow two answers ("ya trim, ya rədd"). TEAM_DECISIONS records what we chose.
"""
import json
from pathlib import Path

import pytest

from app.core.domain_check import belongs_to, check_domain

CASES_FILE = Path(__file__).parent / "data" / "domain_validation_cases.json"
CASES = json.loads(CASES_FILE.read_text(encoding="utf-8"))["cases"]

# Team decision: spaces around the domain are trimmed, so " kapital.az " is accepted.
TEAM_DECISIONS = {" kapital.az ": "accept"}


@pytest.mark.parametrize("case", CASES, ids=[repr(case["input"]) for case in CASES])
def test_domain_validation_case(case):
    expected = TEAM_DECISIONS.get(case["input"], case["expected"])
    domain, problem = check_domain(case["input"])

    if expected == "accept":
        assert problem is None
        assert domain == case.get("normalized", case["input"].strip().lower())
    elif expected in ("reject", "reject_or_punycode"):
        assert domain is None
    elif expected == "accept_as_other_domain":
        # Accepted as its own domain, but it is NOT an asset of kapital.az.
        assert problem is None
        assert not belongs_to(domain, "kapital.az")
    elif expected == "accept_with_idn_warning":
        assert domain == case["input"]
    elif expected == "accept_as_subdomain_of_kapital.az":
        assert belongs_to(domain, "kapital.az")
    else:
        pytest.fail(f"Unknown expected value: {expected}")
