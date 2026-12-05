"""Runs one passive scan from start to end.

Read collect_results() from top to bottom: it is the whole scan in order.
1. discovery (certificate logs, passive DNS, Subfinder) -> assets and certificates
2. services on the found IPs, with CVE scores, CISA KEV and IP reputation
3. reputation of our own domain, and lookalike domains of the brand
4. risk ranking and changes since the previous scan
"""
import logging
import uuid

from app.brand.lookalike_risk import lookalike_findings
from app.brand.lookalikes import find_lookalikes
from app.core import database
from app.core.assets import build_assets
from app.core.certificates import build_certificates
from app.core.changes import compare_scans, mark_new_certificates, new_service_keys
from app.core.risk import build_service_findings, reputation_finding, sort_findings
from app.core.services import build_services
from app.core.time_utils import now_utc, to_iso
from app.sources.demo_sources import DemoSources, is_demo_domain
from app.sources.live_sources import LiveSources

logger = logging.getLogger(__name__)

DISCOVERY_KINDS = ("CERT_TRANSPARENCY", "PASSIVE_DNS", "SUBDOMAIN_ENUMERATION")
FAILED_STATUSES = ("FAILED", "TIMEOUT", "RATE_LIMITED")


def new_scan_job(root_domain, aliases, username):
    """A new scan job with status RUNNING."""
    return {
        "id": "scan-" + uuid.uuid4().hex[:12],
        "rootDomain": root_domain,
        "aliases": aliases,
        "status": "RUNNING",
        "mode": "PASSIVE",
        "dataOrigin": "SYNTHETIC" if is_demo_domain(root_domain) else "LIVE",
        "startedBy": username,
        "createdAt": to_iso(now_utc()),
        "completedAt": None,
        "sourceRuns": [],
        "error": None,
    }


def run_scan(job):
    """Runs in the background after a scan is started. Never lets an error escape."""
    try:
        results = collect_results(job)
        database.save_results(job, results)
        logger.info("Scan %s for %s finished: %s", job["id"], job["rootDomain"], job["status"])
    except Exception:
        logger.exception("Scan %s stopped with an error", job["id"])
        job["status"] = "FAILED"
        job["error"] = {"code": "SCAN_ERROR", "message": "The scan stopped because of an internal error."}
        job["completedAt"] = to_iso(now_utc())
        database.save_job(job)


def pick_sources(job):
    """Demo domain -> data from demo_data/. Any other domain -> the real passive APIs."""
    if job["dataOrigin"] == "SYNTHETIC":
        scan_number = database.count_finished_scans(job["rootDomain"], "SYNTHETIC") + 1
        return DemoSources(job["rootDomain"], scan_number)
    return LiveSources()


def collect_results(job):
    """The whole scan, step by step. Returns everything the dashboard shows."""
    domain = job["rootDomain"]
    now = now_utc()
    previous = database.get_previous_results(domain, job["dataOrigin"], job["id"])
    sources = pick_sources(job)
    aliases = sorted(set(job["aliases"]) | set(sources.approved_aliases))

    # 1. Discovery: certificate logs and passive DNS give us names and IPs.
    raw_certificates = sources.find_certificates(domain)
    raw_hosts = sources.find_hosts(domain)
    assets, asset_notes = build_assets(domain, aliases, raw_certificates, raw_hosts, to_iso(now))
    certificates = build_certificates(raw_certificates, domain, aliases, now)
    mark_new_certificates(previous, certificates)

    # 2. Services on our IPs, then CVE scores, actively exploited CVEs and IP reputation.
    raw_services = sources.find_services(ip_addresses(assets))
    cves = cve_ids(raw_services)
    cve_scores = sources.find_cve_scores(cves)
    exploited = sources.find_exploited(cves)
    abuse_scores = sources.find_ip_reputation(sorted({item["ip"] for item in raw_services if item.get("ip")}))
    services, service_notes = build_services(raw_services, assets, cve_scores, exploited, abuse_scores, now)

    # 3. Is our own domain in a threat feed? Which lookalike domains imitate the brand?
    reputation = sources.check_domain_reputation(domain)
    lookalikes = find_lookalikes(domain, aliases, sources, previous)

    # 4. Findings ranked by risk, and changes since the previous scan.
    findings = build_service_findings(services, new_service_keys(previous, services))
    findings += [finding for finding in [reputation_finding(domain, reputation, to_iso(now))] if finding]
    findings = sort_findings(findings + lookalike_findings(lookalikes))
    current = {"assets": assets, "services": services, "certificates": certificates,
               "lookalikes": lookalikes, "findings": findings}
    alerts = compare_scans(previous, current, sources.runs, now)

    finish_job(job, sources.runs)
    return {
        "scan": job,
        "comparedWithScanId": previous["scan"]["id"] if previous else None,
        "aliases": aliases,
        **current,
        "alerts": alerts,
        "notes": asset_notes + service_notes,
    }


def ip_addresses(assets):
    """IPs of our own assets (not of third parties), in a stable order."""
    ips = []
    for asset in assets:
        if asset["ownership"] == "THIRD_PARTY":
            continue
        for ip in asset["ipAddresses"]:
            if ip not in ips:
                ips.append(ip)
    return ips


def cve_ids(raw_services):
    """All CVE numbers of all services, without duplicates."""
    ids = set()
    for service in raw_services:
        ids.update(service.get("cves") or [])
    return sorted(ids)


def finish_job(job, runs):
    """Set the final status, the end time and the source runs on the job."""
    job["sourceRuns"] = runs
    job["status"] = scan_status(runs)
    job["completedAt"] = to_iso(now_utc())
    if job["status"] == "FAILED":
        job["error"] = {"code": "NO_SOURCE_ANSWERED", "message": "No certificate or DNS source answered. Try again later."}


def scan_status(runs):
    """COMPLETED, PARTIAL (some source failed) or FAILED (all discovery sources failed)."""
    discovery = [run for run in runs if run["kind"] in DISCOVERY_KINDS and run["status"] != "NOT_CONFIGURED"]
    if discovery and all(run["status"] in FAILED_STATUSES for run in discovery):
        return "FAILED"
    if any(run["status"] in FAILED_STATUSES for run in runs):
        return "PARTIAL"
    return "COMPLETED"
