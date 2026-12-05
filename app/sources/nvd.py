"""NVD (NIST National Vulnerability Database): the official CVSS score of a CVE. Key: NVD_API_KEY.

Shodan only tells us a CVE number. NVD tells us how dangerous it is (0-10).
"""
from app.sources.http_client import get_json

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Newest CVSS version first; old CVEs only have version 2.
METRIC_NAMES = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]


def get_cve(cve_id, api_key):
    """Ask NVD about one CVE."""
    headers = {"apiKey": api_key} if api_key else {}
    body = get_json(URL, params={"cveId": cve_id}, headers=headers)
    return parse_cve(body or {})


def parse_cve(body):
    """NVD answer -> {"score": 9.8, "summary": "..."}, or None if the CVE is unknown."""
    items = body.get("vulnerabilities", [])
    if not items:
        return None
    cve = items[0].get("cve", {})
    return {"score": best_score(cve.get("metrics", {})), "summary": english_summary(cve)}


def best_score(metrics):
    """The newest CVSS version that exists."""
    for name in METRIC_NAMES:
        if metrics.get(name):
            return metrics[name][0]["cvssData"]["baseScore"]
    return None


def english_summary(cve):
    """The English description, at most 200 characters."""
    for description in cve.get("descriptions", []):
        if description.get("lang") == "en":
            return description["value"][:200]
    return ""
