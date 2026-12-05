"""Shodan: an index of internet scans. Key: SHODAN_API_KEY.

We only read what Shodan already collected; Omicron never connects to the
target itself, so this stays passive.
find_services: open ports of one IP (Shodan host API, or the free InternetDB
when there is no key).
"""
from app.core.time_utils import normalize_time
from app.sources.http_client import SourceError, get_json

HOST_URL = "https://api.shodan.io/shodan/host/{ip}"
INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"


def find_services(ip, api_key):
    """Open ports of one IP: Shodan host API, or InternetDB as a fallback."""
    if api_key:
        try:
            body = get_json(HOST_URL.format(ip=ip), params={"key": api_key})
            return parse_host(body or {}, ip)
        except SourceError as error:
            # Free Shodan plans may open only some IPs ("Requires membership").
            # Then we fall back to the free InternetDB for this IP. Rate limits are not hidden.
            if error.status != "FAILED":
                raise
    body = get_json(INTERNETDB_URL.format(ip=ip))
    return parse_internetdb(body or {}, ip)


def parse_host(body, ip):
    """Shodan host API: one entry per open port, with product, CVEs and scan time."""
    services = []
    for item in body.get("data", []):
        product = " ".join(part for part in [item.get("product"), item.get("version")] if part)
        services.append({
            "ip": ip,
            "port": item.get("port"),
            "transport": item.get("transport") or "tcp",
            "product": product or None,
            "cves": sorted((item.get("vulns") or {}).keys()),
            "observedAt": normalize_time(item.get("timestamp")),
            "provider": "Shodan",
            "hsts": hsts_from_banner(item),
        })
    return services


def hsts_from_banner(item):
    """For web services: does the saved HTTP answer have the HSTS header? None = not a web service."""
    if "http" not in item:
        return None
    return "strict-transport-security" in (item.get("data") or "").lower()


def parse_internetdb(body, ip):
    """InternetDB gives only port numbers and CVEs for the whole IP, and no scan time."""
    services = []
    for port in body.get("ports", []):
        services.append({
            "ip": ip,
            "port": port,
            "transport": "tcp",
            "product": None,
            # InternetDB does not say which port a CVE belongs to, so every port gets the list.
            "cves": sorted(body.get("vulns", [])),
            "observedAt": None,
            "provider": "Shodan InternetDB",
        })
    return services
