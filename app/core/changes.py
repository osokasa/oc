"""Compares this scan with the previous scan of the same domain (docs/CHANGE_RULES.md).

Important rule: if a provider was down this time, something missing from its
data is NOT reported as removed. It is reported as UNCONFIRMED instead.
Scanning the same data twice gives no alerts at all.
"""
from app.core.time_utils import to_iso

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
EVIDENCE_ORDER = {"UNVERIFIED": 0, "EXISTS": 1, "REPORTED": 2}
DOWN_STATUSES = ("FAILED", "TIMEOUT", "RATE_LIMITED", "NOT_CONFIGURED")


def service_key(service):
    """A service is identified by host and port."""
    return f"{service['hostname']}:{service['port']}"


def new_service_keys(previous, services):
    """Services that the previous scan did not have (used by risk rule R9)."""
    if previous is None:
        return set()
    old_keys = {service_key(service) for service in previous["services"]}
    return {service_key(service) for service in services if service_key(service) not in old_keys}


def mark_new_certificates(previous, certificates):
    """Set isNew on certificates that the previous scan did not have."""
    if previous is None:
        return
    old_ids = {certificate["id"] for certificate in previous["certificates"]}
    for certificate in certificates:
        certificate["isNew"] = certificate["id"] not in old_ids


def compare_scans(previous, current, runs, now):
    """Return the list of change alerts, most severe first."""
    if previous is None:
        return []
    down_sources = {run["source"] for run in runs if run["status"] in DOWN_STATUSES}
    alerts = []
    alerts += asset_changes(previous["assets"], current["assets"], down_sources)
    alerts += service_changes(previous["services"], current["services"], down_sources)
    alerts += certificate_changes(current["certificates"])
    alerts += lookalike_changes(previous["lookalikes"], current["lookalikes"])
    alerts += finding_changes(previous["findings"], current["findings"])

    alerts.sort(key=lambda alert: -SEVERITY_ORDER[alert["severity"]])
    for number, alert in enumerate(alerts, start=1):
        alert["id"] = f"alert-{number}"
        alert["detectedAt"] = to_iso(now)
    return alerts


def make_alert(alert_type, severity, title, target, detail, entity=None):
    """One change alert."""
    return {"type": alert_type, "severity": severity, "title": title, "target": target, "detail": detail, "entity": entity}


def missing_alert(what, target, sources, down_sources):
    """Something disappeared. Was its source down (UNCONFIRMED) or is it really gone?"""
    for source in sources:
        if source in down_sources:
            return make_alert("UNCONFIRMED", "LOW", f"{what} not confirmed this scan", target,
                              f"{source} was unavailable, so this is not counted as removed.")
    return make_alert(f"REMOVED_{what.upper()}", "LOW", f"{what} no longer reported", target,
                      "It was in the previous scan, but no source reports it now.")


def asset_changes(old_assets, new_assets, down_sources):
    """New and missing hostnames."""
    old = {asset["hostname"]: asset for asset in old_assets}
    new = {asset["hostname"]: asset for asset in new_assets}
    alerts = []
    for hostname, asset in new.items():
        if hostname not in old:
            alerts.append(make_alert("NEW_ASSET", "MEDIUM", "New asset discovered", hostname,
                                     asset["relationshipEvidence"], {"kind": "asset", "id": asset["id"]}))
    for hostname, asset in old.items():
        if hostname not in new:
            alerts.append(missing_alert("Asset", hostname, asset["sources"], down_sources))
    return alerts


def service_changes(old_services, new_services, down_sources):
    """New, changed and missing ports, and HSTS on/off."""
    old = {service_key(service): service for service in old_services}
    new = {service_key(service): service for service in new_services}
    alerts = []
    for key, service in new.items():
        entity = {"kind": "asset", "id": service["assetId"]}
        before = old.get(key)
        if before is None:
            alerts.append(make_alert("NEW_SERVICE", "HIGH", f"New service: {service['serviceName']} on port {service['port']}",
                                     key, f"Reported by {', '.join(service['providers'])}.", entity))
            continue
        if before["product"] != service["product"]:
            alerts.append(make_alert("CHANGED_SERVICE", "MEDIUM", f"Service changed on port {service['port']}", key,
                                     f"{before['product']} -> {service['product']}.", entity))
        if before.get("hsts") is False and service.get("hsts") is True:
            alerts.append(make_alert("SECURITY_HEADER", "LOW", "HSTS turned on", key,
                                     "The site now tells browsers to always use HTTPS (good change).", entity))
        if before.get("hsts") is True and service.get("hsts") is False:
            alerts.append(make_alert("SECURITY_HEADER", "MEDIUM", "HSTS turned off", key,
                                     "The site no longer forces HTTPS. Check the web server configuration.", entity))
    for key, service in old.items():
        if key not in new:
            alerts.append(missing_alert("Service", key, service["providers"], down_sources))
    return alerts


def certificate_changes(certificates):
    """Certificates that are new in this scan."""
    alerts = []
    for certificate in certificates:
        if not certificate["isNew"]:
            continue
        ours = certificate["relation"] == "OWNED"
        alerts.append(make_alert("NEW_CERTIFICATE", "MEDIUM" if ours else "HIGH",
                                 "New certificate in CT logs" if ours else "New certificate for a name that is not yours",
                                 ", ".join(certificate["dnsNames"]),
                                 f"Issued by {certificate['issuer']}.", {"kind": "certificate", "id": certificate["id"]}))
    return alerts


def lookalike_changes(old_lookalikes, new_lookalikes):
    """New lookalikes with evidence, and lookalikes with more evidence than before."""
    old = {candidate["domain"]: candidate for candidate in old_lookalikes}
    alerts = []
    for candidate in new_lookalikes:
        entity = {"kind": "lookalike", "id": candidate["id"]}
        before = old.get(candidate["domain"])
        has_evidence = candidate["candidateStatus"] != "UNVERIFIED"
        if before is None and has_evidence:
            alerts.append(make_alert("NEW_LOOKALIKE", "HIGH", "New lookalike domain with evidence", candidate["displayDomain"],
                                     ", ".join(candidate["techniques"]), entity))
        elif before and EVIDENCE_ORDER[candidate["candidateStatus"]] > EVIDENCE_ORDER[before["candidateStatus"]]:
            alerts.append(make_alert("LOOKALIKE_EVIDENCE", "HIGH", "Lookalike has new evidence", candidate["displayDomain"],
                                     f"{before['candidateStatus']} -> {candidate['candidateStatus']}.", entity))
    return alerts


def finding_changes(old_findings, new_findings):
    """Our domain newly in a threat feed, and findings with a higher severity."""
    old = {finding["id"]: finding for finding in old_findings}
    alerts = []
    for finding in new_findings:
        entity = {"kind": "finding", "id": finding["id"]}
        before = old.get(finding["id"])
        if before is None and finding["category"] == "DOMAIN_REPUTATION":
            alerts.append(make_alert("DOMAIN_REPORTED", finding["severity"], finding["title"], finding["target"],
                                     "Your domain appeared in a threat feed since the previous scan.", entity))
        elif before and SEVERITY_ORDER[finding["severity"]] > SEVERITY_ORDER[before["severity"]]:
            alerts.append(make_alert("RISK_INCREASED", finding["severity"], f"Risk increased: {finding['title']}", finding["target"],
                                     f"{before['severity']} ({before['riskScore']}) -> {finding['severity']} ({finding['riskScore']}).",
                                     entity))
    return alerts
