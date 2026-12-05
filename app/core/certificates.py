"""Builds the certificate list from the certificate-log answers.

The same certificate often comes from two providers. Two entries are the same
certificate when they have the same names and the same start date. If a source
gives no dates (some demo feeds), its own certificate id is used instead.
relation = OWNED when the certificate has at least one of our names, otherwise
OTHER (for example a lookalike's certificate seen in the feed).
"""
import hashlib

from app.core.domain_check import owner_of
from app.core.time_utils import days_between, parse_time

MAX_CERTIFICATES = 100
EXPIRING_SOON_DAYS = 30


def certificate_key(raw):
    """What makes two entries the same certificate: names + start date, or the source's id."""
    if raw["notBefore"]:
        return raw["notBefore"] + "|" + ",".join(sorted(raw["dnsNames"]))
    return "id|" + raw["serial"]


def build_certificates(raw_certificates, root_domain, aliases, now):
    """Merge the certificates of all providers and keep the 100 newest."""
    merged = {}
    for raw in raw_certificates:
        key = certificate_key(raw)
        if key in merged:
            if raw["provider"] not in merged[key]["providers"]:
                merged[key]["providers"].append(raw["provider"])
            continue
        merged[key] = make_certificate(key, raw, root_domain, aliases, now)
    newest_first = sorted(merged.values(), key=lambda item: item["notBefore"] or "", reverse=True)
    return newest_first[:MAX_CERTIFICATES]


def make_certificate(key, raw, root_domain, aliases, now):
    """One certificate record, with status and whether it has our names."""
    ours = any(owner_of(name, root_domain, aliases) for name in raw["dnsNames"])
    return {
        "id": "cert-" + hashlib.sha256(key.encode()).hexdigest()[:12],
        "commonName": raw["commonName"],
        "dnsNames": raw["dnsNames"],
        "issuer": raw["issuer"],
        "notBefore": raw["notBefore"],
        "notAfter": raw["notAfter"],
        "status": certificate_status(raw["notAfter"], now),
        "relation": "OWNED" if ours else "OTHER",
        "isNew": False,  # changes.py sets this after comparing with the previous scan
        "providers": [raw["provider"]],
    }


def certificate_status(not_after, now):
    """VALID, EXPIRING_SOON (30 days), EXPIRED or UNKNOWN."""
    end = parse_time(not_after)
    if end is None:
        return "UNKNOWN"
    days_left = days_between(now, end)
    if days_left < 0:
        return "EXPIRED"
    if days_left <= EXPIRING_SOON_DAYS:
        return "EXPIRING_SOON"
    return "VALID"
