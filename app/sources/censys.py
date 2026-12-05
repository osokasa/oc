"""Censys Platform: open ports of an IP and when Censys scanned them. Key: CENSYS_API_TOKEN.

Together with Shodan this gives us two independent views of the same IP.
If both report a port, we trust it more (rule R5).
"""
from app.core.time_utils import normalize_time
from app.sources.http_client import get_json

URL = "https://api.platform.censys.io/v3/global/asset/host/{ip}"


def find_services(ip, token):
    """Ask Censys which ports of the IP are open."""
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.censys.api.v3.host.v1+json"}
    body = get_json(URL.format(ip=ip), headers=headers)
    return parse_host(body or {}, ip)


def parse_host(body, ip):
    """Censys answer -> our service format, with the scan time."""
    resource = body.get("result", {}).get("resource", {})
    services = []
    for item in resource.get("services", []):
        services.append({
            "ip": ip,
            "port": item.get("port"),
            "transport": item.get("transport_protocol") or "tcp",
            "product": item.get("protocol"),
            "cves": [],
            "observedAt": normalize_time(item.get("scan_time")),
            "provider": "Censys",
        })
    return services
