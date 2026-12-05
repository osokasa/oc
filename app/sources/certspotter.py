"""Cert Spotter (SSLMate): another Certificate Transparency search. Key: CERTSPOTTER_API_KEY.

It is faster and more reliable than crt.sh. It works without a key too,
but with a lower request limit.
"""
from app.core.time_utils import normalize_time
from app.sources.http_client import get_json

URL = "https://api.certspotter.com/v1/issuances"


def find_certificates(domain, api_key, include_subdomains=True):
    """Ask Cert Spotter for certificates of the domain (and its subdomains)."""
    params = {
        "domain": domain,
        "include_subdomains": "true" if include_subdomains else "false",
        "expand": ["dns_names", "issuer"],
    }
    headers = {}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    rows = get_json(URL, params=params, headers=headers)
    return parse_certificates(rows or [])


def parse_certificates(rows):
    """Cert Spotter answer -> our certificate format."""
    certificates = []
    for row in rows:
        names = [name.lower() for name in row.get("dns_names", [])]
        not_before = normalize_time(row.get("not_before"))
        not_after = normalize_time(row.get("not_after"))
        if not names or not not_before or not not_after:
            continue
        issuer = row.get("issuer") or {}
        certificates.append({
            "serial": "certspotter-" + str(row.get("id")),
            "commonName": names[0],
            "dnsNames": names,
            "issuer": issuer.get("friendly_name") or issuer.get("name") or "Unknown issuer",
            "notBefore": not_before,
            "notAfter": not_after,
            "provider": "Cert Spotter",
        })
    return certificates
