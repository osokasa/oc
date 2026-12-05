"""AlienVault OTX: free threat-intelligence platform. Key: OTX_API_KEY.

- find_hosts:            passive DNS, i.e. which names pointed to which IPs
- count_threat_reports:  in how many threat reports ("pulses") a domain appears
"""
from app.core.domain_check import belongs_to
from app.core.time_utils import normalize_time
from app.sources.http_client import get_json

PASSIVE_DNS_URL = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
GENERAL_URL = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
TIMEOUT = 30


def find_hosts(domain, api_key):
    """Ask OTX passive DNS which names of the domain pointed to which IPs."""
    body = get_json(PASSIVE_DNS_URL.format(domain=domain), headers={"X-OTX-API-KEY": api_key}, timeout=TIMEOUT)
    return parse_passive_dns(body or {}, domain)


def parse_passive_dns(body, domain):
    """OTX answer -> our host format; only A records give an IP."""
    hosts = []
    for record in body.get("passive_dns", []):
        hostname = (record.get("hostname") or "").lower()
        if "_" in hostname or not belongs_to(hostname, domain):
            continue
        hosts.append({
            "hostname": hostname,
            "ip": record.get("address") if record.get("record_type") == "A" else None,
            "provider": "OTX passive DNS",
            "lastSeen": normalize_time(record.get("last")),
        })
    return hosts


def count_threat_reports(domain, api_key):
    """In how many OTX threat reports (pulses) the domain appears."""
    body = get_json(GENERAL_URL.format(domain=domain), headers={"X-OTX-API-KEY": api_key}, timeout=TIMEOUT)
    if body is None:
        return 0
    return body.get("pulse_info", {}).get("count", 0)
