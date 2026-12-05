"""Reads the demo files in demo_data/ and turns each one into the same "snapshot" format.

There are three file formats:
- northstar.json            our own format, with a first and a second scan, times as "days ago"
- lumorabank.json, ...      one snapshot of observations (inventory, CT, DNS, services, lookalikes)
- zirvon.json               several runs of observations (run-01 = baseline, run-02 = later)

The team's files are used as they are. All their times are moved forward so that
the file's own "now" becomes today: old stays old, future stays future, the demo never ages.
"""
from datetime import timedelta

from app.core.time_utils import now_utc, parse_time, to_iso


def empty_snapshot():
    """A snapshot with every list empty."""
    return {"aliases": [], "certificates": [], "hosts": [], "services": [], "cves": {}, "exploited": {},
            "ipReputation": {}, "domainReputation": [], "lookalikeChecks": {}, "brandCandidates": []}


def shifted(text, shift):
    """A time from the file, moved by `shift`. None stays None."""
    moment = parse_time(text)
    if moment is None:
        return None
    return to_iso(moment + shift)


# ---- northstar.json ---------------------------------------------------------

def days_ago(days):
    """Days before today (midnight UTC), so the same certificate is identical in two scans."""
    if days is None:
        return None
    midnight = now_utc().replace(hour=0, minute=0, second=0)
    return to_iso(midnight - timedelta(days=days))


def from_northstar(data, scan_number):
    """northstar.json -> snapshot (first or second scan)."""
    part = data["first_scan"] if scan_number == 1 else data["second_scan"]
    snapshot = empty_snapshot()
    for item in part["certificates"]:
        snapshot["certificates"].append({
            "serial": item["serial"], "commonName": item["commonName"], "dnsNames": item["dnsNames"],
            "issuer": item["issuer"], "notBefore": days_ago(item["issuedDaysAgo"]),
            "notAfter": days_ago(-item["expiresInDays"]), "provider": item["provider"],
        })
    for item in part["hosts"]:
        snapshot["hosts"].append({"hostname": item["hostname"], "ip": item["ip"], "provider": item["provider"],
                                  "lastSeen": days_ago(item["seenDaysAgo"])})
    for item in part["services"]:
        snapshot["services"].append({
            "ip": item["ip"], "port": item["port"], "transport": item["transport"], "product": item["product"],
            "cves": item["cves"], "observedAt": days_ago(item["seenDaysAgo"]), "provider": item["provider"],
        })
    snapshot["cves"] = part["cves"]
    snapshot["exploited"] = part["exploited"]
    snapshot["ipReputation"] = part["ipReputation"]
    for domain, item in part["lookalikeChecks"].items():
        certificate = {"issuer": item["issuer"], "issuedAt": days_ago(item["issuedDaysAgo"]), "provider": "Cert Spotter"}
        snapshot["lookalikeChecks"][domain] = {"certificate": certificate, "resolves": False,
                                               "threatReports": len(item["reportedBy"]), "reportedBy": item["reportedBy"]}
    return snapshot


# ---- lumorabank.json / selviaclinic.json (one snapshot) ----------------------

def from_snapshot_file(data):
    """lumorabank.json / selviaclinic.json -> snapshot."""
    shift = now_utc() - parse_time(data["as_of"])
    observations = data["input"]
    snapshot = empty_snapshot()
    snapshot["aliases"] = data.get("approved_aliases", [])

    for item in observations.get("inventory", []):
        snapshot["hosts"].append({"hostname": item["hostname"].lower(), "ip": None, "provider": "Asset inventory",
                                  "lastSeen": shifted(item.get("observed_at"), shift)})
    for item in observations.get("dns_observations", []):
        for ip in item.get("addresses", []):
            snapshot["hosts"].append({"hostname": item["hostname"].lower(), "ip": ip, "provider": "Passive DNS",
                                      "lastSeen": shifted(item.get("observed_at"), shift)})

    certificates_by_id = {}
    for item in observations.get("certificate_observations", []):
        names = [name.lower() for name in item["san_dns"]]
        certificate = {"serial": item["evidence_id"], "commonName": names[0], "dnsNames": names,
                       "issuer": "issuer not in the feed", "notBefore": None, "notAfter": None, "provider": "CT log"}
        certificates_by_id[item["evidence_id"]] = (certificate, shifted(item.get("observed_at"), shift))
        snapshot["certificates"].append(certificate)

    for item in observations.get("service_observations", []):
        snapshot["services"].append({
            "hostname": item["hostname"].lower(), "ip": None, "port": item["port"], "transport": item["protocol"],
            "product": item.get("service_name"), "cves": [], "observedAt": shifted(item.get("observed_at"), shift),
            "provider": "Service export", "confidence": item.get("confidence"),
            "context": item.get("service_context"),
            "exposure": "external" if item.get("exposure_context") == "external_observation" else "internal",
        })

    for item in observations.get("lookalike_observations", []):
        domain = item["candidate_domain"].lower()
        certificate = None
        for evidence_id in item.get("certificate_evidence", []):
            if evidence_id in certificates_by_id:
                found, seen = certificates_by_id[evidence_id]
                certificate = {"issuer": found["issuer"], "issuedAt": seen, "provider": "CT log"}
        snapshot["brandCandidates"].append(domain)
        snapshot["lookalikeChecks"][domain] = {"certificate": certificate, "resolves": item.get("dns_status") == "resolves",
                                               "threatReports": 0, "reportedBy": []}
    return snapshot


# ---- zirvon.json (several runs) ----------------------------------------------

def from_runs_file(data, scan_number):
    """zirvon.json -> snapshot of run 1, run 2, ... (the last run repeats)."""
    runs = data["runs"]
    run = runs[min(scan_number, len(runs)) - 1]
    shift = now_utc() - parse_time(runs[-1]["observed_at"])
    seen = shifted(run["observed_at"], shift)
    observations = run["observations"]
    snapshot = empty_snapshot()
    snapshot["aliases"] = data["brand"].get("approved_aliases", [])

    for hostname, addresses in observations.get("dns_a", {}).items():
        for ip in addresses:
            snapshot["hosts"].append({"hostname": hostname.lower(), "ip": ip, "provider": "Passive DNS", "lastSeen": seen})

    hsts_by_host = {}
    for item in observations.get("https_responses", []):
        header_names = [name.lower() for name in item.get("headers", {})]
        hsts_by_host[item["hostname"].lower()] = "strict-transport-security" in header_names

    for item in observations.get("services", []):
        hostname = item["hostname"].lower()
        snapshot["services"].append({
            "hostname": hostname, "ip": item.get("ip"), "port": item["port"], "transport": item["transport"],
            "product": item.get("service"), "cves": [], "observedAt": seen, "provider": "Service export",
            "hsts": hsts_by_host.get(hostname) if item["port"] == 443 else None,
        })

    for item in observations.get("ct_issuances", []):
        names = [name.lower() for name in item["dns_names"]]
        snapshot["certificates"].append({"serial": item["id"], "commonName": names[0], "dnsNames": names,
                                         "issuer": item.get("issuer", "issuer not in the feed"), "notBefore": None,
                                         "notAfter": None, "provider": "CT log"})

    reported = {item["hostname"].lower() for item in observations.get("domain_reputation", [])
                if item.get("report_status") not in (None, "no_report")}
    for domain in observations.get("brand_candidates", []):
        domain = domain.lower()
        certificate = None
        for item in observations.get("ct_issuances", []):
            if domain in [name.lower() for name in item["dns_names"]]:
                certificate = {"issuer": item.get("issuer", "issuer not in the feed"), "issuedAt": seen, "provider": "CT log"}
        snapshot["brandCandidates"].append(domain)
        snapshot["lookalikeChecks"][domain] = {
            "certificate": certificate, "resolves": domain in observations.get("dns_a", {}),
            "threatReports": 1 if domain in reported else 0, "reportedBy": ["Reputation feed"] if domain in reported else [],
        }
    return snapshot
