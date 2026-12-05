"""Demo sources: fictional data from demo_data/, no network at all.

DemoSources has the same methods as LiveSources (live_sources.py), so the
scan code does not care which one it gets. The first scan of a demo domain
reads the first run of its file, the next scan reads the next run. When the
file has no more runs, the last one is repeated (then no change alerts should appear).
"""
import json

from app import config
from app.sources import demo_formats
from app.sources.source_runs import make_run

DEMO_FILES = {
    "northstar.example": "northstar.json",
    "lumorabank.test": "lumorabank.json",
    "selviaclinic.test": "selviaclinic.json",
    "zirvon.test": "zirvon.json",
}


def is_demo_domain(domain):
    """True for the fictional demo domains."""
    return domain in DEMO_FILES


def load_snapshot(domain, scan_number):
    """Read the demo file of this domain and turn it into a snapshot."""
    with open(config.DEMO_FOLDER / DEMO_FILES[domain], encoding="utf-8") as file:
        data = json.load(file)
    if "first_scan" in data:
        return demo_formats.from_northstar(data, scan_number)
    if "runs" in data:
        return demo_formats.from_runs_file(data, scan_number)
    return demo_formats.from_snapshot_file(data)


class DemoSources:
    # Demo data costs nothing, so every lookalike candidate can be checked.
    """Same methods as LiveSources, but the answers come from demo_data/."""
    max_lookalike_checks = 100

    def __init__(self, domain, scan_number):
        """Load the demo data for this scan number."""
        self.data = load_snapshot(domain, scan_number)
        self.approved_aliases = self.data["aliases"]
        self.runs = []

    def record(self, source, kind):
        """Add an OK source run for the demo."""
        self.runs.append(make_run(f"{source} (demo)", kind, "OK", "Demo data from demo_data/."))

    def find_certificates(self, domain):
        """Demo certificates."""
        self.record("Certificate logs", "CERT_TRANSPARENCY")
        return self.data["certificates"]

    def find_hosts(self, domain):
        """Demo hostnames and IPs."""
        self.record("Passive DNS and inventory", "PASSIVE_DNS")
        return self.data["hosts"]

    def find_services(self, ips):
        """Demo open ports."""
        self.record("Service index", "SERVICE_INDEX")
        return self.data["services"]

    def find_cve_scores(self, cve_ids):
        """Demo NVD scores of the asked CVEs."""
        self.record("NVD", "VULN_DATABASE")
        return {cve_id: info for cve_id, info in self.data["cves"].items() if cve_id in cve_ids}

    def find_exploited(self, cve_ids):
        """Demo CISA KEV entries of the asked CVEs."""
        self.record("CISA KEV", "VULN_DATABASE")
        return {cve_id: info for cve_id, info in self.data["exploited"].items() if cve_id in cve_ids}

    def find_ip_reputation(self, ips):
        """Demo AbuseIPDB scores of the asked IPs."""
        self.record("AbuseIPDB", "IP_REPUTATION")
        return {ip: score for ip, score in self.data["ipReputation"].items() if ip in ips}

    def check_domain_reputation(self, domain):
        """Demo threat-feed reports about our own domain."""
        self.record("URLhaus / Pulsedive", "THREAT_INTEL")
        return self.data["domainReputation"]

    def brand_candidates(self, domain):
        """Lookalike names a brand monitor reported in the demo file."""
        return self.data["brandCandidates"]

    def check_lookalikes(self, domains):
        """Demo evidence (certificate, DNS, threat feeds) for each candidate."""
        self.record("Lookalike checks", "THREAT_INTEL")
        empty = {"certificate": None, "resolves": False, "threatReports": 0, "reportedBy": []}
        return {domain: self.data["lookalikeChecks"].get(domain, empty) for domain in domains}
