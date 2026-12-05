"""Netlas.io: an internet-scan database, like Shodan and Censys in one. Key: NETLAS_API_KEY.

We use its domain search: every known subdomain of the domain and the IP
addresses it pointed to (A records), with the date Netlas saw it.
"""
from app.core.domain_check import belongs_to
from app.core.time_utils import normalize_time
from app.sources.http_client import get_json

URL = "https://app.netlas.io/api/domains/"
PAGES = 3  # 20 names per page; 3 pages keep us inside the free daily limit


def find_hosts(domain, api_key):
    """Ask Netlas for subdomains and their IPs (up to 3 pages)."""
    hosts = []
    for page in range(PAGES):
        body = get_json(URL, params={"q": f"domain:*.{domain} OR domain:{domain}", "start": page * 20,
                                     "fields": "domain,a", "source_type": "include"},
                        headers={"X-API-Key": api_key})
        items = (body or {}).get("items", [])
        hosts += parse_domains(items, domain)
        if len(items) < 20:
            break
    return hosts


def parse_domains(items, domain):
    """Netlas answer -> our host format; names outside the domain are dropped."""
    hosts = []
    for item in items:
        data = item.get("data", {})
        hostname = (data.get("domain") or "").lower()
        if "_" in hostname or not belongs_to(hostname, domain):
            continue
        seen = normalize_time(item.get("scan_label"))
        addresses = data.get("a") or [None]
        for ip in addresses:
            hosts.append({"hostname": hostname, "ip": ip, "provider": "Netlas", "lastSeen": seen})
    return hosts
