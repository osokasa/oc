"""Turns port observations (Shodan, Censys, demo exports) into clean service records.

Cleaning steps, each one counted in a data quality note:
- observations from an internal scan are dropped (they are not visible from the internet)
- the same host:port from several observations is merged into one service
- a time in the future is a broken source: it becomes "unknown"
Each service also gets: worst NVD score, CISA KEV match, AbuseIPDB score,
how sure the observation is, and what kind of service it is (context).
"""
from app.core.time_utils import days_between, is_future, parse_time, to_iso

STALE_AFTER_DAYS = 30
# If more names than this share one IP, it is probably a CDN or shared hosting (rule R7).
MAX_NAMES_FOR_DIRECT_LINK = 3
CONFIDENCE_SCORES = {"high": 0.8, "medium": 0.6, "low": 0.4}
DEFAULT_CONFIDENCE = 0.6

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 104: "DICOM", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 502: "Modbus", 993: "IMAPS", 1433: "MS SQL", 2375: "Docker API",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP (alt)",
    8443: "HTTPS (alt)", 9200: "Elasticsearch", 10000: "Webmin", 11211: "Memcached", 27017: "MongoDB",
}
REMOTE_ACCESS_PORTS = {23, 3389, 5900}   # SSH (22) is normal for servers, so it is not here
FILE_SHARING_PORTS = {139, 445}
DATABASE_PORTS = {1433, 3306, 5432, 6379, 9200, 11211, 27017}
MANAGEMENT_PORTS = {2082, 2083, 2086, 2087, 2375, 5985, 5986, 7001, 8443, 8834, 9090, 9443, 10000}
MANAGEMENT_WORDS = ("admin", "manage", "panel", "cpanel", "webmin", "jenkins", "grafana", "kibana", "portainer")
WEB_PORTS = {80, 443, 8080}
MAIL_PORTS = {25, 110, 143, 465, 587, 993, 995}
# Context names used in the demo exports -> our names.
CONTEXT_NAMES = {"remote_desktop": "remote_access", "public_web": "web"}


def build_services(raw_services, assets, cve_scores, exploited, abuse_scores, now):
    """Returns (services, data quality notes)."""
    assets_by_name = {asset["hostname"]: asset for asset in assets}
    names_by_ip = hostnames_by_ip(assets)
    services = {}
    counts = {"internal": 0, "duplicates": 0, "future": 0, "no_time": 0}

    for raw in raw_services:
        if raw.get("exposure") == "internal":
            counts["internal"] += 1
            continue
        hostname = pick_hostname(raw, assets_by_name, names_by_ip)
        if hostname is None:
            continue
        observed = parse_time(raw["observedAt"])
        if is_future(observed, now):
            counts["future"] += 1
            observed = None
        key = f"{hostname}:{raw['port']}"
        if key in services:
            counts["duplicates"] += 1
            merge(services[key], raw, observed)
        else:
            services[key] = start_service(raw, hostname, assets_by_name[hostname], names_by_ip, observed)

    result = [finish_service(service, cve_scores, exploited, abuse_scores, now) for service in services.values()]
    counts["no_time"] = sum(1 for service in result if service["observedAt"] is None)
    return result, quality_notes(counts)


def hostnames_by_ip(assets):
    """Which of our hostnames point to each IP."""
    result = {}
    for asset in assets:
        for ip in asset["ipAddresses"]:
            result.setdefault(ip, []).append(asset["hostname"])
    return result


def pick_hostname(raw, assets_by_name, names_by_ip):
    """The asset this observation belongs to, or None if we cannot link it to one of our names."""
    if raw.get("hostname"):
        return raw["hostname"] if raw["hostname"] in assets_by_name else None
    names = names_by_ip.get(raw.get("ip"), [])
    return names[0] if names else None


def start_service(raw, hostname, asset, names_by_ip, observed):
    """First observation of a host:port: make the service record."""
    ip = raw.get("ip") or (asset["ipAddresses"][0] if asset["ipAddresses"] else None)
    if asset["ownership"] == "THIRD_PARTY":
        attribution = "THIRD_PARTY"
    elif len(names_by_ip.get(ip, [])) > MAX_NAMES_FOR_DIRECT_LINK:
        attribution = "INDIRECT"
    else:
        attribution = "DIRECT"
    return {
        "id": f"svc-{hostname}-{raw['port']}",
        "assetId": asset["id"],
        "hostname": hostname,
        "ip": ip,
        "port": raw["port"],
        "protocol": (raw.get("transport") or "tcp").upper(),
        "serviceName": SERVICE_NAMES.get(raw["port"], f"Port {raw['port']}"),
        "product": raw.get("product"),
        "context": CONTEXT_NAMES.get(raw.get("context"), raw.get("context")) or guess_context(raw["port"], hostname),
        "vulnerabilities": list(raw.get("cves") or []),
        "providers": [raw["provider"]],
        "observationConfidence": CONFIDENCE_SCORES.get(raw.get("confidence"), DEFAULT_CONFIDENCE),
        "attribution": attribution,
        "observed": observed,
        "hsts": raw.get("hsts"),
    }


def merge(service, raw, observed):
    """A second observation of the same host:port: keep the best of both."""
    if raw["provider"] not in service["providers"]:
        service["providers"].append(raw["provider"])
    for cve_id in raw.get("cves") or []:
        if cve_id not in service["vulnerabilities"]:
            service["vulnerabilities"].append(cve_id)
    service["product"] = service["product"] or raw.get("product")
    if service["hsts"] is None:
        service["hsts"] = raw.get("hsts")
    confidence = CONFIDENCE_SCORES.get(raw.get("confidence"), DEFAULT_CONFIDENCE)
    service["observationConfidence"] = max(service["observationConfidence"], confidence)
    if observed and (service["observed"] is None or observed > service["observed"]):
        service["observed"] = observed


def finish_service(service, cve_scores, exploited, abuse_scores, now):
    """Add times, freshness, CVSS, KEV and AbuseIPDB data to a service."""
    observed = service.pop("observed")
    service["vulnerabilities"].sort()
    service["observedAt"] = to_iso(observed) if observed else None
    service["retrievedAt"] = to_iso(now)
    service["freshness"] = freshness(observed, now)
    service["worstCvss"] = worst_cvss(service["vulnerabilities"], cve_scores)
    service["exploitedCves"] = [cve_id for cve_id in service["vulnerabilities"] if cve_id in exploited]
    service["ransomwareCves"] = [cve_id for cve_id in service["exploitedCves"] if exploited[cve_id].get("ransomware")]
    service["abuseScore"] = abuse_scores.get(service["ip"], 0)
    return service


def guess_context(port, hostname):
    """What kind of service is it? Decides which risk rule applies."""
    first_label = hostname.split(".")[0]
    if port == 104:
        return "medical_imaging"
    if port in REMOTE_ACCESS_PORTS:
        return "remote_access"
    if port in FILE_SHARING_PORTS:
        return "file_sharing"
    if port in DATABASE_PORTS:
        return "database"
    if port in MANAGEMENT_PORTS or any(word in first_label for word in MANAGEMENT_WORDS):
        return "management_interface"
    if port in WEB_PORTS:
        return "web"
    if port in MAIL_PORTS:
        return "mail"
    return "other"


def worst_cvss(cve_ids, cve_scores):
    """Highest NVD score among the service's CVEs, or None if we know no score."""
    scores = [cve_scores[cve_id]["score"] for cve_id in cve_ids if cve_scores.get(cve_id, {}).get("score")]
    return max(scores) if scores else None


def freshness(observed, now):
    """FRESH, STALE (older than 30 days) or UNKNOWN (the source gave no usable time)."""
    if observed is None:
        return "UNKNOWN"
    if days_between(observed, now) > STALE_AFTER_DAYS:
        return "STALE"
    return "FRESH"


def quality_notes(counts):
    """Readable notes for the Overview page from the counters."""
    texts = {
        "internal": "observation(s) came from an internal scan and were ignored: they are not visible from the internet.",
        "duplicates": "duplicate observation(s) of the same host and port were merged into one service.",
        "future": "observation(s) had a time in the future (broken source); that time is treated as unknown.",
        "no_time": "service(s) have no observation time; they are shown as 'Time unknown' with lower confidence.",
    }
    return [f"{counts[name]} {texts[name]}" for name in texts if counts[name]]
