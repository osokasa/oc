from app.core.labels import confidence_label, severity_for_score
from app.core.risk import add_up, make_hit, reputation_finding, service_finding, sort_findings


def service(**changes):
    base = {"id": "svc-rdp.example.com-3389", "assetId": "asset-rdp.example.com", "hostname": "rdp.example.com",
            "ip": "203.0.113.5", "port": 3389, "protocol": "TCP", "serviceName": "RDP", "product": None,
            "context": "remote_access", "vulnerabilities": [], "worstCvss": None, "exploitedCves": [],
            "ransomwareCves": [], "abuseScore": 0, "providers": ["Shodan"], "observationConfidence": 0.6,
            "attribution": "DIRECT", "observedAt": "2026-12-01T00:00:00Z", "retrievedAt": "2026-12-05T00:00:00Z",
            "freshness": "FRESH", "hsts": None}
    base.update(changes)
    return base


def rule_ids(finding):
    return [hit["ruleId"] for hit in finding["ruleHits"]]


def test_severity_bands():
    assert [severity_for_score(score) for score in (100, 85, 84, 70, 69, 40, 39, 0)] == \
        ["CRITICAL", "CRITICAL", "HIGH", "HIGH", "MEDIUM", "MEDIUM", "LOW", "LOW"]
    assert [confidence_label(value) for value in (0.9, 0.7, 0.5, 0.39)] == ["HIGH", "HIGH", "MEDIUM", "LOW"]


def test_add_up_applies_caps():
    result = add_up([make_hit("A", 80, 0.8, "a"), make_hit("B", 40, 0.5, "b")], max_score=84)
    assert (result["riskScore"], result["confidenceScore"]) == (84, 0.9)


def test_plain_web_server_is_not_a_finding():
    assert service_finding(service(port=443, serviceName="HTTPS", context="web"), is_new=False) is None


def test_exposed_rdp_is_high():
    finding = service_finding(service(), is_new=False)
    assert rule_ids(finding) == ["R0", "R3"]
    assert (finding["riskScore"], finding["severity"]) == (70, "HIGH")


def test_management_interface_on_a_forgotten_host():
    finding = service_finding(service(hostname="old-admin.example.com", port=8443, context="management_interface"), is_new=False)
    assert rule_ids(finding) == ["R0", "R14", "R16"]
    assert finding["riskScore"] == 60


def test_kev_cve_makes_a_web_server_high():
    finding = service_finding(service(port=443, context="web", vulnerabilities=["CVE-2021-41773"],
                                      exploitedCves=["CVE-2021-41773"], ransomwareCves=["CVE-2021-41773"]), is_new=False)
    assert rule_ids(finding) == ["R0", "R4", "R13"]
    assert (finding["riskScore"], finding["severity"]) == (70, "HIGH")
    assert "ransomware" in finding["ruleHits"][2]["reason"]


def test_database_with_everything_is_critical():
    finding = service_finding(service(port=9200, context="database", vulnerabilities=["CVE-1"], worstCvss=9.8,
                                      abuseScore=80), is_new=True)
    assert rule_ids(finding) == ["R0", "R3", "R4", "R10", "R11", "R9"]
    assert (finding["riskScore"], finding["severity"]) == (100, "CRITICAL")


def test_unknown_time_lowers_confidence_not_risk():
    fresh = service_finding(service(), is_new=False)
    unknown = service_finding(service(observedAt=None, freshness="UNKNOWN"), is_new=False)
    assert unknown["riskScore"] == fresh["riskScore"]
    assert unknown["confidenceScore"] < fresh["confidenceScore"] <= 0.9
    assert unknown["confidenceScore"] <= 0.5


def test_observation_confidence_is_the_starting_confidence():
    assert service_finding(service(observationConfidence=0.8), is_new=False)["confidenceScore"] == 0.8
    assert service_finding(service(observationConfidence=0.4), is_new=False)["confidenceScore"] == 0.4


def test_shared_ip_needs_review_and_third_party_is_not_ours():
    finding = service_finding(service(attribution="INDIRECT"), is_new=False)
    assert (finding["riskScore"], finding["status"]) == (50, "NEEDS_REVIEW")
    assert service_finding(service(attribution="THIRD_PARTY"), is_new=False) is None


def test_every_finding_explains_itself():
    finding = service_finding(service(vulnerabilities=["CVE-2021-1"]), is_new=False)
    assert len(finding["reasons"]) == len(finding["ruleHits"])
    assert finding["evidence"] and finding["limitations"] and finding["recommendedAction"]


def test_domain_reputation_finding():
    assert reputation_finding("example.com", [], "2026-12-05T00:00:00Z") is None
    finding = reputation_finding("example.com", [{"source": "URLhaus", "detail": "2 URLs", "active": True}],
                                 "2026-12-05T00:00:00Z")
    assert rule_ids(finding) == ["R18", "R19"]
    assert (finding["riskScore"], finding["severity"]) == (80, "HIGH")


def test_findings_are_sorted_by_risk_then_confidence():
    low = {"riskScore": 40, "confidenceScore": 0.9, "title": "b"}
    high = {"riskScore": 90, "confidenceScore": 0.1, "title": "a"}
    sure = {"riskScore": 40, "confidenceScore": 0.95, "title": "c"}
    assert sort_findings([low, high, sure]) == [high, sure, low]
