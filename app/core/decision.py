"""Decision layer (docs/DECISION_MODEL.md): what to do first, and why.

It adds no new score. It reads the findings that risk.py and lookalike_risk.py
already scored, and answers the questions an analyst asks next:

- Queue      which findings need a decision now (risk >= 40). The rest is counted, not hidden away.
- Risk index one number for the whole queue: weighted average of the top 5 (weights 5, 4, 3, 2, 1).
- T·E·C·K    one finding read in four lines: Threat, Exposure, Confidence, Criticality.
- Gözətçi    findings that line up into an attack path, the way an attacker would use them.
- Evidence pack: one finding with its evidence, sealed with SHA-256, for a takedown request.

It is computed when results are read (not stored), so older scans get it too
and a rule change here never needs a new scan.
"""
import hashlib
import json

from app.core.labels import severity_for_score
from app.core.risk import looks_forgotten, sensitive_kind, stable_id
from app.core.time_utils import days_between, now_utc, parse_time, to_iso

DECISION_THRESHOLD = 40  # MEDIUM and above need a decision
INDEX_SIZE = 5
MAX_CHAINS = 4
CHAIN_MIN_SCORE = {"PHISHING": 70}  # a lookalike path needs at least a HIGH lookalike

DATA_CONTEXTS = ("database", "file_sharing", "medical_imaging")
ACCESS_CONTEXTS = ("remote_access", "management_interface")
CRITICAL_NAME_WORDS = ("pay", "odenis", "login", "giris", "auth", "sso", "api", "portal", "bank", "kart", "card")

# What each context means for the business (the K line).
CONTEXT_IMPACT = {
    "database": "A database: customer or business data can be read, changed or deleted.",
    "file_sharing": "File sharing (SMB): internal files, and a common ransomware entry point.",
    "remote_access": "Remote access: the first step from the internet into the internal network.",
    "medical_imaging": "Medical imaging (DICOM): patient data, protected by law.",
    "management_interface": "An admin panel: whoever gets in controls the system behind it.",
}
PORT_IMPACT = {
    502: "Industrial control (Modbus): physical processes depend on it.",
    2375: "Docker API: full control of every container on the host.",
}

# Why confidence went up or down (the C line), by rule id.
CONFIDENCE_NOTES = {
    "R0": "based on passive index data",
    "R1": "the name is generated from your brand",
    "R2": "outside evidence shows it exists",
    "R4": "the CVEs come from the index and are not verified",
    "R5": "several independent sources agree",
    "R6": "the observation is old or has no date",
    "R12": "threat feeds report it",
    "R13": "the CVE is on an official list of exploited CVEs (CISA KEV)",
    "R18": "a threat feed lists your domain",
    "R19": "the listing is still active",
}


# ---------- queue and risk index ----------

def risk_index(findings):
    """Weighted average of the top 5 risk scores (weights 5, 4, 3, 2, 1). 0 when there is nothing."""
    top = sorted((finding["riskScore"] for finding in findings), reverse=True)[:INDEX_SIZE]
    if not top:
        return 0
    weights = list(range(len(top), 0, -1))
    weighted = sum(score * weight for score, weight in zip(top, weights)) / sum(weights)
    return int(weighted + 0.5)  # round half up: 81.5 -> 82


def decision_queue(findings):
    """Ids of the findings that need a decision, highest risk first."""
    ranked = sorted(findings, key=lambda item: (-item["riskScore"], -item["confidenceScore"], item["title"]))
    return [finding["id"] for finding in ranked if finding["riskScore"] >= DECISION_THRESHOLD]


# ---------- lookups ----------

def service_of(finding, services):
    """The service behind an EXPOSED_SERVICE finding (target is host:port)."""
    if finding["category"] != "EXPOSED_SERVICE":
        return None
    host, _, port = finding["target"].rpartition(":")
    for service in services:
        if service["hostname"] == host and str(service["port"]) == port:
            return service
    return None


def lookalike_of(finding, lookalikes):
    """The lookalike behind a LOOKALIKE_DOMAIN finding."""
    if not finding.get("lookalikeId"):
        return None
    return next((item for item in lookalikes if item["id"] == finding["lookalikeId"]), None)


def rule_ids(finding):
    return {hit["ruleId"] for hit in finding["ruleHits"]}


def keyword_of(lookalike):
    """The phishing word in a lookalike name (login, odenis ...), or None."""
    for signal in lookalike["signals"]:
        if signal.startswith("Keyword: "):
            return signal.removeprefix("Keyword: ")
    return None


def shown_name(lookalike):
    """nоrthstar.example (xn--nrthstar-nbh.example) for an IDN, else the domain."""
    if lookalike["displayDomain"] != lookalike["domain"]:
        return f"{lookalike['displayDomain']} ({lookalike['domain']})"
    return lookalike["domain"]


def level_of_severity(severity):
    return {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium"}.get(severity, "low")


# ---------- T·E·C·K ----------

def teck(finding, results):
    """Four lines for one finding: T (threat), E (exposure), C (confidence), K (criticality).
    Each line has a level (high / medium / low) and a sentence built from the data, never a new score."""
    service = service_of(finding, results["services"])
    lookalike = lookalike_of(finding, results["lookalikes"])
    return [
        threat_line(finding),
        exposure_line(finding, service, lookalike, results),
        confidence_line(finding),
        criticality_line(finding, service, lookalike, results),
    ]


# For lookalikes R1 (made from the brand name) is the same on every candidate,
# so the threat line shows the strongest outside evidence instead.
LOOKALIKE_THREAT_ORDER = ("R12", "R2", "R1")


def threat_line(finding):
    """T: the heaviest reason: the rule that adds the most points (for lookalikes: the strongest evidence)."""
    scored = [hit for hit in finding["ruleHits"] if hit["points"] > 0]
    if not scored:
        return {"key": "T", "level": "low", "ruleId": None, "text": "No rule adds risk points to this finding."}
    top = max(scored, key=lambda hit: hit["points"])
    if finding["category"] == "LOOKALIKE_DOMAIN":
        by_id = {hit["ruleId"]: hit for hit in scored}
        top = next((by_id[rule] for rule in LOOKALIKE_THREAT_ORDER if rule in by_id), top)
    return {"key": "T", "level": level_of_severity(finding["severity"]), "ruleId": top["ruleId"], "text": top["reason"]}


def exposure_line(finding, service, lookalike, results):
    """E: how reachable it is from outside, and how recent the observation is."""
    if service:
        product = service["product"] or service["serviceName"]
        parts = [f"{product} answers on {service['protocol']}/{service['port']} from the internet"]
        if service["attribution"] == "INDIRECT":
            parts.append("the IP is shared (CDN or hosting), so it may not be yours")
        else:
            parts.append("the IP belongs to this host")
        parts.append(observation_age(service, results))
        sensitive = bool(sensitive_kind(service)) or service["context"] == "management_interface"
        if service["attribution"] == "INDIRECT" or service["freshness"] != "FRESH":
            level = "medium" if sensitive else "low"
        else:
            level = "high" if sensitive else "medium"
        return {"key": "E", "level": level, "text": "; ".join(parts) + "."}
    if lookalike:
        if lookalike["candidateStatus"] == "REPORTED":
            text, level = f"Threat feeds see it in use ({', '.join(lookalike['reportedBy'])})", "high"
        else:
            because = ", ".join(lookalike["existsBecause"]) or "outside evidence"
            text, level = f"It is registered and set up: {because}", "medium"
        if lookalike["mixedScript"]:
            text += "; it mixes alphabets, so it looks identical to your name"
            level = "high"
        return {"key": "E", "level": level, "text": text + "."}
    if finding["category"] == "DOMAIN_REPUTATION":
        active = "R19" in rule_ids(finding)
        text = "Your domain is on a public threat list that browsers, mail filters and partners read"
        text += "; the listing is still active." if active else "."
        return {"key": "E", "level": "high" if active else "medium", "text": text}
    return {"key": "E", "level": "medium", "text": "Seen in public data."}


def observation_age(service, results):
    """'seen 3 days before the scan', or why the time is unclear."""
    seen = parse_time(service["observedAt"])
    scanned = parse_time(results["scan"].get("completedAt") or results["scan"].get("createdAt"))
    if seen is None:
        return "the source gives no observation time"
    if scanned is None:
        return f"seen {to_iso(seen)[:10]}"
    days = max(0, days_between(seen, scanned))
    if service["freshness"] != "FRESH":
        return f"last seen {days} days before the scan, so it may already be closed"
    return "seen the day of the scan" if days == 0 else f"seen {days} day{'s' if days != 1 else ''} before the scan"


def confidence_line(finding):
    """C: how sure we are, and which rules made us more or less sure."""
    score = finding["confidenceScore"]
    level = "high" if score >= 0.7 else "medium" if score >= 0.4 else "low"
    notes = []
    for hit in finding["ruleHits"]:
        note = CONFIDENCE_NOTES.get(hit["ruleId"])
        if note and note not in notes and (hit["confidenceDelta"] != 0 or hit["ruleId"] == "R0"):
            notes.append(note)
    if finding["status"] == "NEEDS_REVIEW" and finding["category"] == "EXPOSED_SERVICE":
        notes.append("the IP is shared, so a person must confirm it is yours")
    text = f"{finding['confidence'].capitalize()} ({score:.2f})"
    if notes:
        text += ": " + "; ".join(notes)
    return {"key": "C", "level": level, "text": text + ". Passive data only: Omicron did not connect to it."}


def criticality_line(finding, service, lookalike, results):
    """K: what the business loses if this is used against it."""
    root = results["scan"]["rootDomain"]
    if service:
        if service["port"] in PORT_IMPACT:
            text, level = PORT_IMPACT[service["port"]], "high"
        elif service["context"] in CONTEXT_IMPACT:
            text, level = CONTEXT_IMPACT[service["context"]], "high"
        else:
            text, level = "A public service of yours: a compromise is visible to customers and partners.", "medium"
        host = service["hostname"]
        word = next((item for item in CRITICAL_NAME_WORDS if item in host.split(".")[0]), None)
        if host == root:
            text += " It runs on your main domain."
            level = "high"
        elif word:
            text += f" The name points to a '{word}' service that customers or staff depend on."
            level = "high"
        if looks_forgotten(host):
            text += " The name looks like a test or old host: often unpatched, yet often holding real data."
        return {"key": "K", "level": level, "text": text}
    if lookalike:
        word = keyword_of(lookalike)
        if word:
            text = f"It borrows the trust of {lookalike['matchedDomain']} with the word '{word}': aimed at customer logins or payments."
            return {"key": "K", "level": "high", "text": text}
        text = f"It borrows the trust of {lookalike['matchedDomain']}: customers can be fooled into giving their data."
        return {"key": "K", "level": "high" if lookalike["mixedScript"] else "medium", "text": text}
    if finding["category"] == "DOMAIN_REPUTATION":
        return {"key": "K", "level": "high",
                "text": "Your main domain: mail delivery, search ranking and customer trust depend on its reputation."}
    return {"key": "K", "level": "medium", "text": "Part of your public presence."}


# ---------- Gözətçi: attack paths ----------

def build_chains(results):
    """Attack paths, most dangerous first, at most MAX_CHAINS. A finding is used by one path only.
    A path's score is the score of its lead finding: no new number is made up."""
    findings = sorted(results["findings"], key=lambda item: (-item["riskScore"], item["title"]))
    used = set()
    chains = []
    for builder in (phishing_path, exploited_path, data_exposure_path, access_path, forgotten_path, reputation_path):
        chain = builder(findings, results, used)
        if chain:
            chains.append(chain)
            used.update(chain["findingIds"])
    chains.sort(key=lambda chain: (-chain["riskScore"], chain["kind"]))
    return chains[:MAX_CHAINS]


def make_chain(kind, lead, title, narrative, steps, action, finding_ids):
    return {
        "id": stable_id("chain", f"{kind}|{lead['id']}"),
        "kind": kind,
        "title": title,
        "narrative": narrative,
        "riskScore": lead["riskScore"],
        "severity": severity_for_score(lead["riskScore"]),
        "steps": steps,
        "action": action,
        "leadFindingId": lead["id"],
        "findingIds": finding_ids,
    }


def first_free(findings, used, test):
    """The highest-risk finding that matches and is not in another path yet."""
    return next((finding for finding in findings if finding["id"] not in used and test(finding)), None)


def phishing_path(findings, results, used):
    """A lookalike that exists (or is reported) and is at least HIGH."""
    lead = first_free(findings, used, lambda item: item["category"] == "LOOKALIKE_DOMAIN"
                      and item["riskScore"] >= CHAIN_MIN_SCORE["PHISHING"])
    lookalike = lead and lookalike_of(lead, results["lookalikes"])
    if not lookalike:
        return None
    name = shown_name(lookalike)
    steps = [f"{name} imitates {lookalike['matchedDomain']} "
             f"({', '.join(lookalike['techniques'])}; similarity {lookalike['similarity']}/100)"]
    if lookalike["mixedScript"]:
        steps.append("It mixes alphabets, so it looks identical to the real name")
    steps += [f"It is set up: {reason}" for reason in lookalike["existsBecause"]]
    if lookalike["reportedBy"]:
        steps.append(f"Threat feeds already report it: {', '.join(lookalike['reportedBy'])}")
    word = keyword_of(lookalike)
    if word:
        steps.append(f"The name carries the word '{word}', aimed at logins or payments")
    others = [item for item in findings if item["category"] == "LOOKALIKE_DOMAIN"
              and item["id"] != lead["id"] and item["id"] not in used]
    if others:
        names = ", ".join(item["target"] for item in others[:3])
        steps.append(f"{len(others)} more lookalike{'s' if len(others) > 1 else ''} also exist: {names}")
    return make_chain(
        "PHISHING", lead, f"Active phishing path: {lookalike['displayDomain']}",
        f"{lookalike['displayDomain']} can pass for {lookalike['matchedDomain']}. A customer who follows a link "
        "there gives their login or card details to someone else.",
        steps,
        "Download the evidence pack, ask the registrar for a takedown, block the domain on the mail and web "
        "gateways, and warn customers.",
        [lead["id"]] + [item["id"] for item in others[:3]],
    )


def exploited_path(findings, results, used):
    """A public service with a CVE that is exploited in real attacks now (CISA KEV)."""
    lead = first_free(findings, used, lambda item: "R13" in rule_ids(item))
    service = lead and service_of(lead, results["services"])
    if not service:
        return None
    product = service["product"] or service["serviceName"]
    steps = [f"{product} answers on {service['hostname']}:{service['port']}",
             f"{', '.join(service['exploitedCves'])} {'are' if len(service['exploitedCves']) > 1 else 'is'} "
             "in CISA KEV: exploited in real attacks now"]
    if service["ransomwareCves"]:
        steps.append("Ransomware groups use it")
    if service["worstCvss"] is not None and service["worstCvss"] >= 9.0:
        steps.append(f"NVD rates it critical (CVSS {service['worstCvss']})")
    kind = sensitive_kind(service)
    if kind or service["context"] == "management_interface":
        steps.append(f"It is a sensitive service ({kind or 'Admin interface'}): one step from internal systems")
    return make_chain(
        "EXPLOITED_CVE", lead, f"Initial access: exploited CVE on {service['hostname']}",
        "Attackers scan the whole internet for this CVE right now. A public, unpatched service with it is "
        "usually the first door into the network.",
        steps, "Patch it today. Until then, take the service off the internet.", [lead["id"]],
    )


def data_exposure_path(findings, results, used):
    """A database, file share or DICOM server open to the internet."""
    def matches(item):
        service = service_of(item, results["services"])
        return bool(service) and service["context"] in DATA_CONTEXTS and service["attribution"] != "INDIRECT"
    lead = first_free(findings, used, matches)
    if not lead:
        return None
    service = service_of(lead, results["services"])
    kind = sensitive_kind(service)
    steps = [f"{kind} answers on {service['hostname']}:{service['port']}",
             "Passive data cannot tell whether a password is set: treat it as open until checked"]
    if service["vulnerabilities"]:
        steps.append(f"The index reports CVEs for it: {', '.join(service['vulnerabilities'][:3])}")
    if "R11" in rule_ids(lead):
        steps.append("The IP is often reported for abuse")
    if "R9" in rule_ids(lead):
        steps.append("It appeared since the previous scan")
    others = [item for item in findings if item["id"] not in used and item["id"] != lead["id"] and matches(item)]
    if others:
        steps.append(f"{len(others)} more data service{'s' if len(others) > 1 else ''} open: "
                     + ", ".join(item["target"] for item in others[:3]))
    return make_chain(
        "DATA_EXPOSURE", lead, f"Data exposure: {kind} open on {service['hostname']}",
        "Databases and file shares open to the internet are a leading cause of data leaks and ransomware.",
        steps,
        "Move it to a private network or behind a VPN today, require a password, and check the access logs "
        "for unknown connections.",
        [lead["id"]] + [item["id"] for item in others[:3]],
    )


def access_path(findings, results, used):
    """An admin panel or remote access (RDP, VNC ...) reachable from the internet."""
    def matches(item):
        service = service_of(item, results["services"])
        return bool(service) and service["context"] in ACCESS_CONTEXTS and service["attribution"] != "INDIRECT"
    lead = first_free(findings, used, matches)
    if not lead:
        return None
    service = service_of(lead, results["services"])
    kind = sensitive_kind(service) or "Admin interface"
    steps = [f"{kind} answers on {service['hostname']}:{service['port']}"]
    if service["vulnerabilities"]:
        steps.append(f"The index reports CVEs for it: {', '.join(service['vulnerabilities'][:3])}")
    if looks_forgotten(service["hostname"]):
        steps.append("The name looks like a test or old host: these are often left unpatched")
    steps.append("Passive data cannot see whether MFA is on: password guessing works against it")
    return make_chain(
        "INITIAL_ACCESS", lead, f"Initial access: {kind} on {service['hostname']}",
        "An admin panel or remote-access service on the internet is a direct target for password guessing "
        "and known exploits. If it falls, the attacker controls what is behind it.",
        steps,
        "Put it behind a VPN or an IP allowlist and turn on MFA. If nobody uses it, switch it off.",
        [lead["id"]],
    )


def forgotten_path(findings, results, used):
    """A test, old or backup host with a finding (rule R16)."""
    lead = first_free(findings, used, lambda item: "R16" in rule_ids(item)
                      and item["riskScore"] >= DECISION_THRESHOLD)
    service = lead and service_of(lead, results["services"])
    if not service:
        return None
    steps = [f"{service['hostname']} is a public name",
             "The name looks like a test, old or backup host",
             f"{service['product'] or service['serviceName']} answers on port {service['port']}"]
    return make_chain(
        "FORGOTTEN", lead, f"Forgotten environment: {service['hostname']}",
        "Test and old hosts drop out of patching and monitoring, but often keep real data and old passwords.",
        steps, "Switch it off if nobody uses it; otherwise put it behind company login and patch it.",
        [lead["id"]],
    )


def reputation_path(findings, results, used):
    """Our own domain is listed in a malware or phishing feed."""
    lead = first_free(findings, used, lambda item: item["category"] == "DOMAIN_REPUTATION")
    if not lead:
        return None
    steps = [reason for reason in lead["reasons"][:3]]
    return make_chain(
        "REPUTATION", lead, f"Your own domain is used against you: {lead['target']}",
        "A threat feed lists your domain for malware or phishing. Mail filters and browsers read these lists, "
        "and customers may already have been hit.",
        steps, lead["recommendedAction"], [lead["id"]],
    )


# ---------- everything together ----------

def decision_view(results):
    """The decision block added to GET /scans/{id}/results."""
    findings = results["findings"]
    queue = decision_queue(findings)
    return {
        "threshold": DECISION_THRESHOLD,
        "riskIndex": risk_index(findings),
        "queue": queue,
        "hiddenCount": len(findings) - len(queue),
        "funnel": {
            "assets": len(results["assets"]),
            "services": len(results["services"]),
            "certificates": len(results["certificates"]),
            "lookalikeNames": len(results["lookalikes"]),
            "findings": len(findings),
            "decisions": len(queue),
        },
        "chains": build_chains(results),
        "teck": {finding["id"]: teck(finding, results) for finding in findings},
    }


# ---------- evidence pack ----------

def canonical_json(data):
    """The exact text the seal is computed on: sorted keys, no spaces, UTF-8."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def evidence_pack(results, finding_id):
    """One finding with everything needed for a takedown request, sealed with SHA-256. None if unknown."""
    finding = next((item for item in results["findings"] if item["id"] == finding_id), None)
    if finding is None:
        return None
    scan = results["scan"]
    lookalike = lookalike_of(finding, results["lookalikes"])
    service = service_of(finding, results["services"])
    content = {
        "product": "Omicron",
        "kind": "evidence-pack",
        "version": 1,
        "generatedAt": to_iso(now_utc()),
        "scan": {key: scan.get(key) for key in ("id", "rootDomain", "mode", "dataOrigin", "createdAt", "completedAt")},
        "finding": {key: finding.get(key) for key in (
            "id", "title", "category", "riskScore", "severity", "confidence", "confidenceScore", "status",
            "target", "ruleHits", "reasons", "evidence", "recommendedAction", "limitations",
            "firstSeenAt", "lastSeenAt")},
        "teck": teck(finding, results),
        "attackPaths": [chain["title"] for chain in build_chains(results) if finding["id"] in chain["findingIds"]],
        "lookalike": {key: lookalike.get(key) for key in (
            "domain", "displayDomain", "matchedDomain", "techniques", "similarity", "signals", "mixedScript",
            "candidateStatus", "existsBecause", "reportedBy", "evidence")} if lookalike else None,
        "service": {key: service.get(key) for key in (
            "hostname", "ip", "port", "protocol", "serviceName", "product", "context", "vulnerabilities",
            "exploitedCves", "providers", "observedAt", "retrievedAt")} if service else None,
    }
    digest = hashlib.sha256(canonical_json(content).encode("utf-8")).hexdigest()
    return {**content, "seal": {
        "algorithm": "SHA-256",
        "value": digest,
        "covers": "every field except 'seal', as JSON with sorted keys, no spaces, UTF-8",
    }}
