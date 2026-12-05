"""Small helpers for the pages: readable labels, overview numbers, search, CSV export."""
import csv
import io
from datetime import datetime

VIEWS = {
    "overview": "Overview", "assets": "Assets", "services": "Services", "certificates": "Certificates",
    "lookalikes": "Lookalikes", "findings": "Findings", "changes": "Changes",
}
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
FAILED_STATUSES = ("FAILED", "TIMEOUT", "RATE_LIMITED")

LABELS = {
    "ROOT_DOMAIN": "Root domain", "SUBDOMAIN": "Subdomain", "WILDCARD": "Wildcard", "THIRD_PARTY": "Third party",
    "OWNED": "Ours", "ALIAS": "Approved alias", "CONFIRMED": "Confirmed", "LIKELY": "Likely", "UNVERIFIED": "Unverified",
    "FRESH": "Fresh", "STALE": "Stale", "UNKNOWN": "Time unknown", "DIRECT": "Linked to hostname",
    "INDIRECT": "Shared IP (CDN?)", "EXISTS": "Exists (cert / DNS)", "REPORTED": "Reported by threat feeds",
    "VALID": "Valid", "EXPIRING_SOON": "Expiring soon", "EXPIRED": "Expired", "OTHER": "Not ours",
    "OK": "OK", "NO_DATA": "No data", "NOT_CONFIGURED": "Not configured", "FAILED": "Failed", "TIMEOUT": "Timeout",
    "RATE_LIMITED": "Rate limited", "OPEN": "Open", "NEEDS_REVIEW": "Needs review",
    "EXPOSED_SERVICE": "Exposed service", "LOOKALIKE_DOMAIN": "Lookalike domain", "DOMAIN_REPUTATION": "Domain reputation",
    "remote_access": "Remote access", "file_sharing": "File sharing", "database": "Database", "medical_imaging": "Medical imaging",
    "management_interface": "Management interface", "web": "Web", "mail": "Mail", "other": "Other",
}
TONES = {
    "OK": "ok", "NO_DATA": "muted", "NOT_CONFIGURED": "muted", "FAILED": "danger", "TIMEOUT": "danger",
    "RATE_LIMITED": "warn", "EXPIRED": "danger", "EXPIRING_SOON": "warn", "VALID": "ok", "UNKNOWN": "muted",
    "REPORTED": "danger", "EXISTS": "warn", "UNVERIFIED": "muted", "STALE": "warn", "FRESH": "ok",
}


def label(value):
    """Readable text for a code like THIRD_PARTY."""
    return LABELS.get(value, str(value))


def tone(value):
    """Colour name of a status pill."""
    return TONES.get(value, "muted")


def short_time(text):
    """'2026-12-05T10:00:00Z' -> '2026-12-05 10:00 UTC'; empty or broken -> 'Unknown'."""
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return "Unknown"


def summarize(results):
    """All numbers of the Overview page, counted from the results."""
    by_severity = {severity: 0 for severity in SEVERITIES}
    for finding in results["findings"]:
        by_severity[finding["severity"]] += 1
    ours = [asset for asset in results["assets"] if asset["ownership"] != "THIRD_PARTY"]
    return {
        "assets": len(ours),
        "confirmed": sum(1 for asset in ours if asset["relationshipStatus"] == "CONFIRMED"),
        "thirdParty": len(results["assets"]) - len(ours),
        "services": len(results["services"]),
        "timeUnknown": sum(1 for service in results["services"] if service["freshness"] != "FRESH"),
        "certificates": len(results["certificates"]),
        "newCertificates": sum(1 for item in results["certificates"] if item["isNew"]),
        "lookalikes": len(results["lookalikes"]),
        "lookalikesWithEvidence": sum(1 for item in results["lookalikes"] if item["candidateStatus"] != "UNVERIFIED"),
        "findings": len(results["findings"]),
        "highPriority": by_severity["CRITICAL"] + by_severity["HIGH"],
        "bySeverity": by_severity,
        "alerts": len(results["alerts"]),
        "failedSources": sum(1 for run in results["scan"]["sourceRuns"] if run["status"] in FAILED_STATUSES),
    }


def nav_counts(results):
    """The numbers next to the menu items."""
    return {"assets": len(results["assets"]), "services": len(results["services"]),
            "certificates": len(results["certificates"]), "lookalikes": len(results["lookalikes"]),
            "findings": len(results["findings"]), "changes": len(results["alerts"]), "overview": ""}


def search(items, query, fields):
    """Keep the items where any of the fields contains the query text (case ignored)."""
    query = (query or "").strip().lower()
    if not query:
        return items
    kept = []
    for item in items:
        text = " ".join(str(item.get(field) or "") for field in fields).lower()
        if query in text:
            kept.append(item)
    return kept


# Which fields the search box looks in, for each view.
SEARCH_FIELDS = {
    "assets": ("assets", ["hostname", "assetType", "ownership", "sources", "ipAddresses"]),
    "services": ("services", ["hostname", "ip", "port", "serviceName", "product", "context", "vulnerabilities", "providers"]),
    "certificates": ("certificates", ["commonName", "dnsNames", "issuer", "status"]),
    "lookalikes": ("lookalikes", ["domain", "displayDomain", "techniques", "candidateStatus", "signals"]),
    "findings": ("findings", ["title", "target", "category", "reasons"]),
    "changes": ("alerts", ["type", "title", "target", "detail"]),
}


def rows_for_view(results, view, query, severity=""):
    """The table rows of one view, after the search box (and the severity filter on Findings)."""
    if view not in SEARCH_FIELDS:
        return []
    key, fields = SEARCH_FIELDS[view]
    rows = search(results[key], query, fields)
    if view == "findings" and severity:
        rows = [row for row in rows if row["severity"] == severity]
    return rows


def safe_cell(value):
    """Stop spreadsheet formula injection: a cell must not start with = + - @."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def findings_csv(results):
    """The findings as CSV text for download."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["severity", "risk", "confidence", "category", "title", "target", "status", "recommended action"])
    for finding in results["findings"]:
        writer.writerow([safe_cell(value) for value in [
            finding["severity"], finding["riskScore"], finding["confidenceScore"], finding["category"],
            finding["title"], finding["target"], finding["status"], finding["recommendedAction"]]])
    return output.getvalue()
