"""VirusTotal: how many antivirus engines flag a domain. Key: VIRUSTOTAL_API_KEY.

Used only for lookalike domains that already have a certificate, because the
free plan allows just 4 requests per minute.
"""
from app.sources.http_client import get_json

URL = "https://www.virustotal.com/api/v3/domains/{domain}"


def count_detections(domain, api_key):
    """Number of engines that call the domain malicious or suspicious (0 if VirusTotal never saw it)."""
    body = get_json(URL.format(domain=domain), headers={"x-apikey": api_key})
    if body is None:
        return 0
    stats = body.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return stats.get("malicious", 0) + stats.get("suspicious", 0)
