"""Turns certificate names and DNS records into a list of assets.

An asset is one hostname. Each one gets an owner:
OWNED        the root domain or its subdomain
ALIAS        an approved other domain of the same company (for example a payment brand)
THIRD_PARTY  a name of another organization that shares a certificate with our names
             (a vendor or hosting company: not ours to fix, but worth knowing)
A certificate that contains none of our names (e.g. a lookalike's) adds no asset.
"""
from app.core.domain_check import owner_of
from app.core.labels import confidence_label

MAX_ASSETS = 250
# A certificate with more names than this is a shared CDN certificate: the foreign
# names on it are other CDN customers, not our vendors, so they are not listed.
MAX_SHARED_NAMES = 10
SCOPE_INPUT = "Scope input"
INVENTORY = "Asset inventory"
TYPE_ORDER = {"ROOT_DOMAIN": 0, "SUBDOMAIN": 1, "WILDCARD": 2, "THIRD_PARTY": 3}


def build_assets(root_domain, aliases, certificates, hosts, seen_at):
    """Returns (assets, data quality notes)."""
    found = {}
    for domain in [root_domain] + aliases:
        add_name(found, domain, SCOPE_INPUT, None)
    for certificate in certificates:
        ours = [name for name in certificate["dnsNames"] if owner_of(name, root_domain, aliases)]
        if not ours:
            continue
        shared_cdn_certificate = len(certificate["dnsNames"]) > MAX_SHARED_NAMES
        for name in certificate["dnsNames"]:
            if name in ours or not shared_cdn_certificate:
                add_name(found, name, certificate["provider"], None)
    for host in hosts:
        if owner_of(host["hostname"], root_domain, aliases):
            add_name(found, host["hostname"], host["provider"], host["ip"])

    assets = [make_asset(name, info, root_domain, aliases, seen_at) for name, info in found.items()]
    assets.sort(key=lambda asset: (TYPE_ORDER[asset["assetType"]], -len(asset["sources"]), asset["hostname"]))
    notes = []
    third_party = [asset for asset in assets if asset["ownership"] == "THIRD_PARTY"]
    if third_party:
        notes.append(f"{len(third_party)} host(s) of other organizations share a certificate with your names "
                     "(shown as third party; their services are not scored as yours).")
    return assets[:MAX_ASSETS], notes


def add_name(found, hostname, source, ip):
    """Remember that `source` reported `hostname` (and maybe its IP)."""
    hostname = hostname.lower().rstrip(".")
    if hostname not in found:
        found[hostname] = {"sources": [], "ips": []}
    if source not in found[hostname]["sources"]:
        found[hostname]["sources"].append(source)
    if ip and ip not in found[hostname]["ips"]:
        found[hostname]["ips"].append(ip)


def make_asset(hostname, info, root_domain, aliases, seen_at):
    """One asset record: type, owner, how sure we are and why."""
    ownership = owner_of(hostname, root_domain, aliases) or "THIRD_PARTY"
    reporters = [source for source in info["sources"] if source != SCOPE_INPUT]

    if hostname == root_domain or hostname in aliases:
        asset_type, status, score = "ROOT_DOMAIN", "CONFIRMED", 0.9
        evidence = "The domain you entered." if hostname == root_domain else "An approved alias domain you entered."
    elif ownership == "THIRD_PARTY":
        asset_type, status, score = "THIRD_PARTY", "UNVERIFIED", 0.3
        evidence = "In a certificate together with your names, but it belongs to another domain. Check who owns it."
    elif hostname.startswith("*."):
        asset_type, status, score = "WILDCARD", "UNVERIFIED", 0.4
        evidence = "Wildcard name in a certificate. It does not prove that any host exists."
    elif INVENTORY in reporters:
        asset_type, status, score = "SUBDOMAIN", "CONFIRMED", 0.9
        evidence = "Listed in your own asset inventory."
    elif len(reporters) >= 2:
        asset_type, status, score = "SUBDOMAIN", "CONFIRMED", 0.85
        evidence = f"Reported by {len(reporters)} independent sources."
    else:
        asset_type, status, score = "SUBDOMAIN", "LIKELY", 0.6
        evidence = f"Reported by one source: {reporters[0]}."

    return {
        "id": "asset-" + hostname,
        "hostname": hostname,
        "assetType": asset_type,
        "ownership": ownership,
        "relationshipStatus": status,
        "relationshipEvidence": evidence,
        "confidence": confidence_label(score),
        "confidenceScore": score,
        "sources": info["sources"],
        "ipAddresses": info["ips"],
        "firstSeenAt": seen_at,
        "lastSeenAt": seen_at,
    }
