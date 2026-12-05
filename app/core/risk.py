"""Risk rules for exposed services and for our own domain's reputation (docs/RISK_RULES.md).

A finding's score is the sum of the points of the rules that matched.
Every matched rule is kept in "ruleHits", so the dashboard can show exactly
why a finding got its score. Confidence is kept separate from risk:
risk = how bad it would be, confidence = how sure we are that the data is right.
"""
import hashlib
import re

from app.core.labels import confidence_label, severity_for_score

MAX_CONFIDENCE = 0.9  # passive data is never 100% certain

# Service kinds that should never be open to the whole internet (rule R3).
SENSITIVE_CONTEXTS = {
    "remote_access": "Remote access", "file_sharing": "File sharing (SMB)", "database": "Database",
    "medical_imaging": "Medical imaging (DICOM)",
}
SENSITIVE_PORTS = {502: "Industrial control (Modbus)", 2375: "Docker API"}
FORGOTTEN_WORDS = ("dev", "test", "staging", "old", "legacy", "backup", "temp", "beta")
CRITICAL_CVSS = 9.0
ABUSE_SCORE_LIMIT = 50


def make_hit(rule_id, points, confidence_change, reason):
    """One matched rule: id, points, confidence change and the reason text."""
    return {"ruleId": rule_id, "points": points, "confidenceDelta": confidence_change, "reason": reason}


def add_up(hits, max_score=100, max_confidence=MAX_CONFIDENCE):
    """Sum the points and confidence changes of all hits, then apply the caps."""
    points = sum(hit["points"] for hit in hits)
    confidence = sum(hit["confidenceDelta"] for hit in hits)
    score = max(0, min(points, max_score))
    confidence = round(max(0, min(confidence, max_confidence, MAX_CONFIDENCE)), 2)
    return {
        "riskScore": score,
        "severity": severity_for_score(score),
        "confidence": confidence_label(confidence),
        "confidenceScore": confidence,
        "ruleHits": hits,
    }


def stable_id(prefix, text):
    """The same text always gives the same id, so two scans can be compared."""
    return prefix + "-" + hashlib.sha256(text.encode()).hexdigest()[:10]


def sensitive_kind(service):
    """A readable name if the service is sensitive (rule R3), else None."""
    if service["port"] in SENSITIVE_PORTS:
        return SENSITIVE_PORTS[service["port"]]
    return SENSITIVE_CONTEXTS.get(service["context"])


def looks_forgotten(hostname):
    """dev-admin, old-portal, staging2 ... : the first label contains one of FORGOTTEN_WORDS as a word."""
    words = re.split(r"[-_0-9]+", hostname.split(".")[0])
    return any(word in FORGOTTEN_WORDS for word in words)


def exposure_hits(service):
    """The main reason a service is a risk: R3, R14 or R4. Empty list = not a finding."""
    hits = []
    kind = sensitive_kind(service)
    if kind:
        hits.append(make_hit("R3", 70, 0, f"{kind} ({service['serviceName']}, port {service['port']}) is open to the internet."))
    elif service["context"] == "management_interface":
        hits.append(make_hit("R14", 50, 0, f"An admin / management interface is reachable from the internet (port {service['port']})."))
    if service["vulnerabilities"]:
        hits.append(make_hit("R4", 25, -0.1, f"CVEs reported by the index (not verified): {', '.join(service['vulnerabilities'][:5])}."))
    return hits


def extra_hits(service, is_new):
    """Rules that add or remove points on top of the main reason (R10, R13, R11, R16, R5, R6, R7, R9)."""
    hits = []
    if service["worstCvss"] is not None and service["worstCvss"] >= CRITICAL_CVSS:
        hits.append(make_hit("R10", 15, 0, f"NVD rates the worst CVE as critical (CVSS {service['worstCvss']})."))
    if service["exploitedCves"]:
        ransomware = " Used in ransomware campaigns." if service["ransomwareCves"] else ""
        hits.append(make_hit("R13", 45, 0.1, f"In CISA KEV, exploited in real attacks now: {', '.join(service['exploitedCves'])}.{ransomware}"))
    if service["abuseScore"] >= ABUSE_SCORE_LIMIT:
        hits.append(make_hit("R11", 10, 0, f"AbuseIPDB: this IP is often reported for abuse (score {service['abuseScore']}/100)."))
    if looks_forgotten(service["hostname"]):
        hits.append(make_hit("R16", 10, 0, "The name looks like a test, old or backup host: these are often forgotten and unpatched."))
    if len(service["providers"]) >= 2:
        hits.append(make_hit("R5", 0, 0.15, f"Several independent sources report it ({', '.join(service['providers'])})."))
    if service["freshness"] != "FRESH":
        hits.append(make_hit("R6", 0, -0.2, "The observation is older than 30 days or its time is unknown."))
    if service["attribution"] == "INDIRECT":
        hits.append(make_hit("R7", -20, 0, "Many names share this IP (CDN or shared hosting), so it may not be yours."))
    if is_new:
        hits.append(make_hit("R9", 10, 0, "New since the previous scan."))
    return hits


def service_finding(service, is_new):
    """The finding of one service, or None if it is not a risk."""
    if service["attribution"] == "THIRD_PARTY":
        return None  # another organization's host: shown in Assets, not scored as ours
    main_hits = exposure_hits(service)
    if not main_hits:
        return None
    base = make_hit("R0", 0, service["observationConfidence"],
                    "Seen in passive internet-scan data. Omicron did not connect to the host.")
    hits = [base] + main_hits + extra_hits(service, is_new)

    # R6 and R7 also limit how confident we can be.
    max_confidence = MAX_CONFIDENCE
    if service["freshness"] != "FRESH":
        max_confidence = 0.5
    if service["attribution"] == "INDIRECT":
        max_confidence = 0.4
    seen_at = service["observedAt"] or service["retrievedAt"]
    return {
        "id": stable_id("find", f"service|{service['hostname']}:{service['port']}"),
        "title": finding_title(service),
        "category": "EXPOSED_SERVICE",
        **add_up(hits, max_confidence=max_confidence),
        "status": "NEEDS_REVIEW" if service["attribution"] == "INDIRECT" else "OPEN",
        "target": f"{service['hostname']}:{service['port']}",
        "assetId": service["assetId"],
        "lookalikeId": None,
        "reasons": [hit["reason"] for hit in hits],
        "evidence": [service_evidence(service)],
        "recommendedAction": recommended_action(service),
        "limitations": service_limitations(service),
        "firstSeenAt": seen_at,
        "lastSeenAt": seen_at,
    }


def finding_title(service):
    """Short title of a service finding."""
    kind = sensitive_kind(service)
    if kind:
        return f"{kind} exposed on {service['hostname']}"
    if service["context"] == "management_interface":
        return f"Management interface exposed on {service['hostname']}"
    software = service["product"] or service["serviceName"]
    return f"Known CVEs in {software} on {service['hostname']}"


def service_evidence(service):
    """Where the data came from, and when it was seen and asked."""
    product = service["product"] or service["serviceName"]
    where = f" on {service['ip']}" if service["ip"] else ""
    return {
        "source": "SERVICE_INDEX",
        "provider": ", ".join(service["providers"]),
        "observedAt": service["observedAt"],
        "retrievedAt": service["retrievedAt"],
        "detail": f"{service['protocol']}/{service['port']} {product}{where}.",
    }


def recommended_action(service):
    """What to do, depending on the kind of service."""
    if service["exploitedCves"]:
        return "Patch now: this CVE is being exploited in real attacks. Until then, block the service from the internet."
    if service["context"] == "database":
        return "Move the database to a private network, require a password and check that no data is public."
    if service["context"] == "medical_imaging":
        return "Close the DICOM port to the internet; allow only the hospital network or a VPN. Patient data may be exposed."
    if sensitive_kind(service) or service["context"] == "management_interface":
        return "Allow access only through a VPN or an IP allowlist, and turn on strong authentication (MFA)."
    return "Update the software to a version without these CVEs, then check the service again."


def service_limitations(service):
    """What this passive finding cannot prove."""
    limits = ["Passive data from an index: Omicron did not connect to the host."]
    if service["observedAt"] is None:
        limits.append("The source gives no usable observation time, so the service may already be closed.")
    else:
        limits.append("The service may have changed since it was observed.")
    return limits


def build_service_findings(services, new_service_keys):
    """Findings of all services (R9 for the new ones)."""
    findings = []
    for service in services:
        is_new = f"{service['hostname']}:{service['port']}" in new_service_keys
        finding = service_finding(service, is_new)
        if finding:
            findings.append(finding)
    return findings


def reputation_finding(domain, reports, retrieved_at):
    """Our own domain is listed in a malware / phishing feed (URLhaus, Pulsedive)."""
    if not reports:
        return None
    hits = [make_hit("R18", 60, 0.6, f"Your domain is listed by: {', '.join(report['source'] for report in reports)}.")]
    if any(report.get("active") for report in reports):
        hits.append(make_hit("R19", 20, 0.1, "At least one listing is still active."))
    return {
        "id": stable_id("find", "reputation|" + domain),
        "title": f"{domain} is listed in a threat feed",
        "category": "DOMAIN_REPUTATION",
        **add_up(hits),
        "status": "OPEN",
        "target": domain,
        "assetId": "asset-" + domain,
        "lookalikeId": None,
        "reasons": [hit["reason"] for hit in hits] + [report["detail"] for report in reports],
        "evidence": [{"source": "THREAT_INTEL", "provider": report["source"], "observedAt": None,
                      "retrievedAt": retrieved_at, "detail": report["detail"]} for report in reports],
        "recommendedAction": "Find and remove the listed files or pages, check the server for a compromise, then ask the feed to delist it.",
        "limitations": ["Old listings can stay in a feed after a cleanup; check the dates in the feed."],
        "firstSeenAt": retrieved_at,
        "lastSeenAt": retrieved_at,
    }


def sort_findings(findings):
    """Highest risk first; for equal risk, the one we are more sure about first."""
    return sorted(findings, key=lambda item: (-item["riskScore"], -item["confidenceScore"], item["title"]))
