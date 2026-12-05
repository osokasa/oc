"""find_lookalikes() with a fake sources object (no network)."""
from app.brand.lookalike_risk import lookalike_finding
from app.brand.lookalikes import MAX_CANDIDATES, find_lookalikes


class FakeSources:
    """Pretends that some candidates have a certificate and are reported by feeds."""
    max_lookalike_checks = 15

    def __init__(self, certificates=(), reported=None, monitored=()):
        self.certificates = set(certificates)
        self.reported = reported or {}
        self.monitored = list(monitored)
        self.asked = []

    def brand_candidates(self, domain):
        return self.monitored

    def check_lookalikes(self, domains):
        self.asked = domains
        checks = {}
        for domain in domains:
            certificate = None
            if domain in self.certificates:
                certificate = {"issuer": "Test CA", "issuedAt": "2026-12-01T00:00:00Z", "provider": "Cert Spotter"}
            reported_by = self.reported.get(domain, [])
            checks[domain] = {"certificate": certificate, "resolves": False, "threatReports": len(reported_by),
                              "reportedBy": reported_by}
        return checks


def by_domain(candidates):
    return {candidate["domain"]: candidate for candidate in candidates}


def test_candidates_are_limited_and_only_top_ones_are_checked():
    sources = FakeSources()
    candidates = find_lookalikes("kapital.az", [], sources, previous=None)
    assert 0 < len(candidates) <= MAX_CANDIDATES
    assert len(sources.asked) == FakeSources.max_lookalike_checks
    assert len({candidate["domain"] for candidate in candidates}) == len(candidates)


def test_generated_only_candidate_stays_medium_or_lower():
    candidates = find_lookalikes("kapital.az", [], FakeSources(), previous=None)
    assert {candidate["candidateStatus"] for candidate in candidates} == {"UNVERIFIED"}
    assert max(candidate["riskScore"] for candidate in candidates) <= 69
    assert all(lookalike_finding(candidate) is None for candidate in candidates)


def test_certificate_and_threat_reports_raise_the_risk():
    sources = FakeSources(certificates=["kapital-pay.az", "xn--kapitl-7nf.az"], reported={"xn--kapitl-7nf.az": ["OTX", "URLhaus"]})
    candidates = by_domain(find_lookalikes("kapital.az", [], sources, previous=None))
    pay, homograph = candidates["kapital-pay.az"], candidates["xn--kapitl-7nf.az"]
    assert (pay["candidateStatus"], pay["riskScore"]) == ("EXISTS", 75)          # R1 40 + R2 25 + RS 10
    assert (homograph["candidateStatus"], homograph["riskScore"]) == ("REPORTED", 85)  # R1 40 + R2 25 + R12 20
    assert homograph["displayDomain"] == "kapitаl.az"
    assert lookalike_finding(homograph)["status"] == "NEEDS_REVIEW"


def test_approved_alias_is_never_a_lookalike():
    candidates = by_domain(find_lookalikes("kapital.az", ["kapital.com"], FakeSources(), previous=None))
    assert "kapital.com" not in candidates


def test_names_from_a_brand_monitor_are_added():
    sources = FakeSources(monitored=["kapital-xidmet.az"])
    candidate = by_domain(find_lookalikes("kapital.az", [], sources, previous=None))["kapital-xidmet.az"]
    assert "Found by brand monitor" in candidate["techniques"]


def test_demo_domain_never_shows_real_domains():
    candidates = find_lookalikes("northstar.example", [], FakeSources(), previous=None)
    assert all(candidate["domain"].endswith(".example") for candidate in candidates)


def test_new_evidence_adds_rule_r9():
    previous = {"lookalikes": [{"domain": "kapital-pay.az", "candidateStatus": "UNVERIFIED"}]}
    candidates = by_domain(find_lookalikes("kapital.az", [], FakeSources(certificates=["kapital-pay.az"]), previous))
    assert "R9" in [hit["ruleId"] for hit in candidates["kapital-pay.az"]["ruleHits"]]
