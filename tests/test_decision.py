"""Decision layer tests (docs/DECISION_MODEL.md): queue, risk index, T·E·C·K, attack paths, evidence pack."""
import hashlib

from app.core.decision import (
    DECISION_THRESHOLD, MAX_CHAINS, build_chains, canonical_json, decision_queue, decision_view, evidence_pack,
    risk_index, teck,
)
from conftest import log_in, start_demo_scan


def hit(rule_id, points, confidence=0.0, reason="reason"):
    return {"ruleId": rule_id, "points": points, "confidenceDelta": confidence, "reason": reason}


def service(host="db.example.com", port=9200, context="database", **extra):
    base = {
        "hostname": host, "port": port, "protocol": "tcp", "ip": "203.0.113.5", "serviceName": "elasticsearch",
        "product": "Elasticsearch 7", "context": context, "attribution": "DIRECT", "freshness": "FRESH",
        "observedAt": "2026-12-01T00:00:00Z", "retrievedAt": "2026-12-03T00:00:00Z", "providers": ["Shodan"],
        "vulnerabilities": [], "exploitedCves": [], "ransomwareCves": [], "worstCvss": None,
    }
    return {**base, **extra}


def service_finding(svc, score, rules, confidence=0.6, status="OPEN"):
    return {
        "id": f"find-{svc['hostname']}-{svc['port']}", "title": f"finding {svc['hostname']}", "category": "EXPOSED_SERVICE",
        "riskScore": score, "severity": "CRITICAL" if score >= 85 else "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW",
        "confidence": "MEDIUM", "confidenceScore": confidence, "status": status,
        "target": f"{svc['hostname']}:{svc['port']}", "ruleHits": rules, "reasons": [r["reason"] for r in rules],
        "lookalikeId": None, "recommendedAction": "fix it", "evidence": [], "limitations": [],
    }


def lookalike(domain="example-login.com", status="EXISTS", **extra):
    base = {
        "id": "like-1", "domain": domain, "displayDomain": domain, "matchedDomain": "example.com",
        "techniques": ["T6 Affix"], "similarity": 70, "signals": ["Keyword: login"], "mixedScript": False,
        "candidateStatus": status, "existsBecause": ["TLS certificate in CT logs"], "reportedBy": [], "evidence": [],
    }
    return {**base, **extra}


def lookalike_finding(like, score, rules):
    return {
        "id": "find-like", "title": "Lookalike", "category": "LOOKALIKE_DOMAIN", "riskScore": score,
        "severity": "HIGH" if score >= 70 else "MEDIUM", "confidence": "HIGH", "confidenceScore": 0.75,
        "status": "NEEDS_REVIEW", "target": like["domain"], "ruleHits": rules, "reasons": [],
        "lookalikeId": like["id"], "recommendedAction": "takedown", "evidence": [], "limitations": [],
    }


def results_with(findings, services=(), lookalikes=()):
    return {
        "scan": {"id": "scan-x", "rootDomain": "example.com", "mode": "PASSIVE", "dataOrigin": "SYNTHETIC",
                 "createdAt": "2026-12-03T00:00:00Z", "completedAt": "2026-12-03T00:00:00Z"},
        "assets": [], "certificates": [], "services": list(services), "lookalikes": list(lookalikes),
        "findings": list(findings),
    }


# ---------- risk index and queue ----------

def test_risk_index_is_the_weighted_average_of_the_top_five():
    findings = [{"riskScore": score} for score in (60, 92, 80, 74, 80, 10)]
    # (92*5 + 80*4 + 80*3 + 74*2 + 60*1) / 15 = 81.87 -> 82 ; the 6th finding is ignored
    assert risk_index(findings) == 82
    assert risk_index([]) == 0
    assert risk_index([{"riskScore": 47}]) == 47


def test_queue_keeps_only_findings_that_need_a_decision():
    low = service_finding(service(port=1), DECISION_THRESHOLD - 1, [hit("R4", 25)])
    medium = service_finding(service(port=2), DECISION_THRESHOLD, [hit("R14", 50)])
    high = service_finding(service(port=3), 90, [hit("R3", 70)])
    assert decision_queue([low, medium, high]) == [high["id"], medium["id"]]
    view = decision_view(results_with([low, medium, high]))
    assert (view["hiddenCount"], view["funnel"]["findings"], view["funnel"]["decisions"]) == (1, 3, 2)


# ---------- T·E·C·K ----------

def test_teck_reads_a_service_finding_from_its_data():
    svc = service()
    finding = service_finding(svc, 95, [hit("R0", 0, 0.6), hit("R3", 70, 0, "Database open."), hit("R5", 0, 0.15)])
    lines = {line["key"]: line for line in teck(finding, results_with([finding], services=[svc]))}
    assert list(lines) == ["T", "E", "C", "K"]
    assert (lines["T"]["ruleId"], lines["T"]["text"]) == ("R3", "Database open.")
    assert lines["E"]["level"] == "high" and "seen 2 days before the scan" in lines["E"]["text"]
    assert "several independent sources agree" in lines["C"]["text"]
    assert lines["K"]["level"] == "high" and "database" in lines["K"]["text"].lower()


def test_shared_or_old_observation_lowers_exposure():
    svc = service(attribution="INDIRECT", freshness="STALE")
    finding = service_finding(svc, 50, [hit("R3", 70), hit("R7", -20)], confidence=0.3, status="NEEDS_REVIEW")
    lines = {line["key"]: line for line in teck(finding, results_with([finding], services=[svc]))}
    assert lines["E"]["level"] == "medium" and "shared" in lines["E"]["text"]
    assert lines["C"]["level"] == "low" and "a person must confirm" in lines["C"]["text"]


def test_lookalike_threat_line_shows_the_outside_evidence_not_the_name_rule():
    like = lookalike(status="REPORTED", reportedBy=["OTX"])
    finding = lookalike_finding(like, 95, [hit("R1", 40, 0.35, "Looks like you."), hit("R2", 25, 0.25, "Exists."),
                                           hit("R12", 20, 0.15, "Reported by OTX.")])
    lines = {line["key"]: line for line in teck(finding, results_with([finding], lookalikes=[like]))}
    assert lines["T"]["ruleId"] == "R12"
    assert lines["E"]["level"] == "high" and "OTX" in lines["E"]["text"]
    assert lines["K"]["level"] == "high" and "'login'" in lines["K"]["text"]


# ---------- Gözətçi: attack paths ----------

def test_paths_take_their_score_from_the_lead_finding_and_use_each_finding_once():
    rdp = service(host="vpn.example.com", port=3389, context="remote_access", product="RDP",
                  exploitedCves=["CVE-2019-0708"], ransomwareCves=["CVE-2019-0708"], worstCvss=9.8)
    rdp_finding = service_finding(rdp, 100, [hit("R3", 70), hit("R4", 25), hit("R13", 45)])
    like = lookalike()
    like_finding = lookalike_finding(like, 75, [hit("R1", 40), hit("R2", 25), hit("RS", 10)])
    chains = build_chains(results_with([rdp_finding, like_finding], services=[rdp], lookalikes=[like]))
    kinds = [chain["kind"] for chain in chains]
    # The exploited RDP is one path only (EXPLOITED_CVE wins over INITIAL_ACCESS), then the phishing path.
    assert kinds == ["EXPLOITED_CVE", "PHISHING"]
    assert [chain["riskScore"] for chain in chains] == [100, 75]
    assert any("Ransomware" in step for step in chains[0]["steps"])
    assert chains[1]["findingIds"] == [like_finding["id"]]


def test_a_medium_lookalike_is_not_an_active_phishing_path():
    like = lookalike()
    finding = lookalike_finding(like, 65, [hit("R1", 40), hit("R2", 25)])
    assert build_chains(results_with([finding], lookalikes=[like])) == []


def test_shared_ip_services_never_start_a_path_and_paths_are_capped():
    shared = service(attribution="INDIRECT")
    findings = [service_finding(shared, 50, [hit("R3", 70), hit("R7", -20)])]
    assert build_chains(results_with(findings, services=[shared])) == []
    many = [service(host=f"h{i}.example.com", port=3389, context="remote_access") for i in range(3)]
    many += [service(host=f"d{i}.example.com") for i in range(3)]
    many += [service(host=f"dev-{i}.example.com", port=8443, context="web") for i in range(2)]
    findings = [service_finding(svc, 70, [hit("R3", 70)]) for svc in many[:6]]
    findings += [service_finding(svc, 50, [hit("R4", 25), hit("R16", 10)]) for svc in many[6:]]
    assert len(build_chains(results_with(findings, services=many))) <= MAX_CHAINS


# ---------- evidence pack ----------

def test_evidence_pack_seal_matches_its_content():
    like = lookalike()
    finding = lookalike_finding(like, 75, [hit("R1", 40), hit("R2", 25), hit("RS", 10)])
    pack = evidence_pack(results_with([finding], lookalikes=[like]), finding["id"])
    body = {key: value for key, value in pack.items() if key != "seal"}
    assert pack["seal"]["value"] == hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    assert pack["lookalike"]["domain"] == like["domain"] and pack["service"] is None
    assert pack["attackPaths"] == ["Active phishing path: example-login.com"]
    # Any change to the content breaks the seal.
    body["finding"]["riskScore"] = 1
    assert pack["seal"]["value"] != hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    assert evidence_pack(results_with([finding]), "find-unknown") is None


# ---------- through the API, with a demo scan ----------

def test_results_have_the_decision_block(client):
    csrf = log_in(client, "kenan", "analyst")
    scan_id = start_demo_scan(client, csrf)
    results = client.get(f"/api/v1/scans/{scan_id}/results").json()
    decision = results["decision"]
    assert decision["riskIndex"] == risk_index(results["findings"])
    assert set(decision["teck"]) == {finding["id"] for finding in results["findings"]}
    assert decision["funnel"]["lookalikeNames"] == len(results["lookalikes"])
    kinds = {chain["kind"] for chain in decision["chains"]}
    assert {"PHISHING", "EXPLOITED_CVE", "DATA_EXPOSURE"} <= kinds
    ids = {finding["id"] for finding in results["findings"]}
    assert all(set(chain["findingIds"]) <= ids for chain in decision["chains"])


def test_evidence_pack_download_needs_login_and_a_real_finding(client):
    scan_id = start_demo_scan(client, log_in(client, "kenan", "analyst"))
    log_in(client, "lala", "viewer")  # a viewer may download it too
    finding_id = client.get(f"/api/v1/scans/{scan_id}/results").json()["findings"][0]["id"]
    response = client.get(f"/api/v1/scans/{scan_id}/findings/{finding_id}/evidence-pack")
    assert response.status_code == 200
    assert response.headers["content-disposition"].startswith('attachment; filename="omicron-evidence-')
    assert response.json()["seal"]["algorithm"] == "SHA-256"
    assert client.get(f"/api/v1/scans/{scan_id}/findings/find-nope/evidence-pack").status_code == 404
    assert client.get(f"/api/v1/scans/scan-nope/findings/{finding_id}/evidence-pack").status_code == 404
    client.cookies.clear()  # logged out
    assert client.get(f"/api/v1/scans/{scan_id}/findings/{finding_id}/evidence-pack").status_code == 401
