"""crt.sh: free search over Certificate Transparency (CT) logs. No API key needed.

Every public TLS certificate is written to CT logs, so the names inside the
certificates show us subdomains. crt.sh is often slow, so it gets more time.
"""
from app.core.time_utils import normalize_time
from app.sources.http_client import get_json

URL = "https://crt.sh/"
TIMEOUT = 45


def find_certificates(domain):
    """Ask crt.sh for every certificate of the domain and its subdomains."""
    rows = get_json(URL, params={"q": f"%.{domain}", "output": "json"}, timeout=TIMEOUT)
    return parse_certificates(rows or [])


def parse_certificates(rows):
    """crt.sh answer -> our certificate format."""
    certificates = {}
    for row in rows:
        serial = row.get("serial_number")
        # crt.sh lists the pre-certificate and the final certificate separately.
        if not serial or serial in certificates:
            continue
        certificates[serial] = {
            "serial": serial,
            "commonName": row.get("common_name") or "",
            "dnsNames": split_names(row.get("name_value") or ""),
            "issuer": short_issuer(row.get("issuer_name") or ""),
            "notBefore": normalize_time(row.get("not_before")),
            "notAfter": normalize_time(row.get("not_after")),
            "provider": "crt.sh",
        }
    return [item for item in certificates.values() if item["notBefore"] and item["notAfter"]]


def split_names(name_value):
    """crt.sh puts all names of a certificate in one text, one name per line."""
    names = []
    for name in name_value.split("\n"):
        name = name.strip().lower()
        if name and name not in names:
            names.append(name)
    return names


def short_issuer(issuer_name):
    """'C=US, O=Let's Encrypt, CN=R3' -> "Let's Encrypt"."""
    for part in issuer_name.split(", "):
        if part.startswith("O="):
            return part[2:].strip('"')
    return issuer_name or "Unknown issuer"
