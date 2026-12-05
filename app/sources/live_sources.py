"""Live sources: the real passive APIs.

LiveSources has the same methods as DemoSources, so the scan code can use
either one. Each method asks the providers, records how each provider did
in self.runs, and returns data in one common format. A failing provider is
recorded and skipped; it never stops the scan.

Independent providers are asked at the same time (run_parallel), so the
scan waits for the slowest one instead of the sum of all of them.
"""
import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor

from app import config
from app.sources import (abuseipdb, censys, certspotter, cisa_kev, crtsh, netlas, nvd, otx, pulsedive, shodan,
                         subfinder, urlhaus, virustotal)
from app.sources.http_client import SourceError
from app.sources.source_runs import make_run, not_configured, run_from_results

# Limits per scan, so one scan stays fast and inside the free API quotas.
MAX_IP_LOOKUPS = 10
MAX_CVE_LOOKUPS = 15
MAX_THREAT_CHECKS = 4      # VirusTotal free plan: 4 requests per minute
SHODAN_PAUSE_SECONDS = 1   # Shodan free plan: about 1 request per second


def run_parallel(jobs):
    """Run functions (without arguments) at the same time; return their results in the same order."""
    with ThreadPoolExecutor(max_workers=max(1, len(jobs))) as pool:
        futures = [pool.submit(job) for job in jobs]
        return [future.result() for future in futures]


def is_public_ip(ip):
    """False for private, local and reserved addresses. We never look those up."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def ask_once(source, kind, function, *args):
    """Call a provider once. Returns (results, run record); on error the results are empty."""
    try:
        results = function(*args)
    except SourceError as error:
        return [], make_run(source, kind, error.status, error.message)
    return results, run_from_results(source, kind, len(results), [])


def ask_each(source, kind, items, function, key, pause=0):
    """Call function(item, key) for every item. Returns ({item: answer}, run record)."""
    answers, errors = {}, []
    for item in items:
        try:
            answers[item] = function(item, key)
        except SourceError as error:
            errors.append(error)
        time.sleep(pause)
    return answers, run_from_results(source, kind, len(answers), errors)


def find_exact_certificates(domain, api_key):
    """Certificates for exactly this name (used for lookalike domains)."""
    return certspotter.find_certificates(domain, api_key, include_subdomains=False)


class LiveSources:
    """Asks the real passive APIs. Same methods as DemoSources."""

    max_lookalike_checks = 15
    approved_aliases = []

    def __init__(self):
        """Start with no source runs."""
        self.runs = []

    def keyed_job(self, source, kind, key_name, function, *args):
        """A job for run_parallel that first checks that the API key exists in .env."""
        key = config.get_api_key(key_name)
        if key is None:
            return lambda: ([], not_configured(source, kind, key_name))
        return lambda: ask_once(source, kind, function, *args, key)

    def collect(self, answers):
        """answers: list of (results, run). Saves the runs and joins the results."""
        joined = []
        for results, run in answers:
            self.runs.append(run)
            joined += results
        return joined

    # ---- the same methods as DemoSources ------------------------------

    def find_certificates(self, domain):
        """crt.sh and Cert Spotter at the same time."""
        key = config.get_api_key("CERTSPOTTER_API_KEY")
        return self.collect(run_parallel([
            lambda: ask_once("crt.sh", "CERT_TRANSPARENCY", crtsh.find_certificates, domain),
            lambda: ask_once("Cert Spotter", "CERT_TRANSPARENCY", certspotter.find_certificates, domain, key),
        ]))

    def find_hosts(self, domain):
        """Netlas, OTX and Subfinder at the same time."""
        jobs = [
            self.keyed_job("Netlas", "PASSIVE_DNS", "NETLAS_API_KEY", netlas.find_hosts, domain),
            self.keyed_job("OTX passive DNS", "PASSIVE_DNS", "OTX_API_KEY", otx.find_hosts, domain),
        ]
        program = subfinder.find_program()
        if program:
            jobs.append(lambda: ask_once("Subfinder", "SUBDOMAIN_ENUMERATION", subfinder.find_hosts, domain, program))
        else:
            self.runs.append(make_run("Subfinder", "SUBDOMAIN_ENUMERATION", "NOT_CONFIGURED",
                                      "Install subfinder or set SUBFINDER_PATH in .env."))
        return self.collect(run_parallel(jobs))

    def find_services(self, ips):
        """Shodan and Censys at the same time, for our public IPs only."""
        public_ips = [ip for ip in ips if is_public_ip(ip)][:MAX_IP_LOOKUPS]
        if not public_ips:
            self.runs.append(make_run("Shodan", "SERVICE_INDEX", "NO_DATA", "No public IP address was found to look up."))
            return []
        shodan_key = config.get_api_key("SHODAN_API_KEY")
        jobs = [lambda: ask_each("Shodan" if shodan_key else "Shodan InternetDB", "SERVICE_INDEX", public_ips,
                                 shodan.find_services, shodan_key, SHODAN_PAUSE_SECONDS if shodan_key else 0)]
        censys_token = config.get_api_key("CENSYS_API_TOKEN")
        if censys_token:
            jobs.append(lambda: ask_each("Censys", "SERVICE_INDEX", public_ips, censys.find_services, censys_token))
        else:
            self.runs.append(not_configured("Censys", "SERVICE_INDEX", "CENSYS_API_TOKEN"))
        services = []
        for answers, run in run_parallel(jobs):
            self.runs.append(run)
            for ip_services in answers.values():
                services += ip_services
        return services

    def find_cve_scores(self, cve_ids):
        """NVD score of each CVE."""
        if not cve_ids:
            self.runs.append(make_run("NVD", "VULN_DATABASE", "NO_DATA", "No CVE numbers were found to look up."))
            return {}
        answers, run = ask_each("NVD", "VULN_DATABASE", cve_ids[:MAX_CVE_LOOKUPS], nvd.get_cve, config.get_api_key("NVD_API_KEY"))
        self.runs.append(run)
        return {cve_id: info for cve_id, info in answers.items() if info}

    def find_exploited(self, cve_ids):
        """Which CVEs are in the CISA KEV list."""
        if not cve_ids:
            self.runs.append(make_run("CISA KEV", "VULN_DATABASE", "NO_DATA", "No CVE numbers were found to check."))
            return {}
        try:
            exploited = cisa_kev.find_exploited(cve_ids)
        except SourceError as error:
            self.runs.append(make_run("CISA KEV", "VULN_DATABASE", error.status, error.message))
            return {}
        self.runs.append(make_run("CISA KEV", "VULN_DATABASE", "OK", f"{len(exploited)} of {len(cve_ids)} CVEs are exploited in the wild."))
        return exploited

    def find_ip_reputation(self, ips):
        """AbuseIPDB score of each public IP."""
        key = config.get_api_key("ABUSEIPDB_API_KEY")
        if key is None:
            self.runs.append(not_configured("AbuseIPDB", "IP_REPUTATION", "ABUSEIPDB_API_KEY"))
            return {}
        public_ips = [ip for ip in ips if is_public_ip(ip)][:MAX_IP_LOOKUPS]
        if not public_ips:
            self.runs.append(make_run("AbuseIPDB", "IP_REPUTATION", "NO_DATA", "No public IP address with open services."))
            return {}
        answers, run = ask_each("AbuseIPDB", "IP_REPUTATION", public_ips, abuseipdb.get_abuse_score, key)
        self.runs.append(run)
        return answers

    def threat_reports(self, domains, checks, label):
        """Ask several threat feeds about the domains at the same time.
        Returns {feed name: {domain: {"detail": text, "active": bool}}} with only the domains the feed reports."""
        jobs = [self.keyed_report_job(f"{source} ({label})", key_name, domains, function)
                for source, key_name, function in checks]
        results = {}
        for (source, _, _), (answers, run) in zip(checks, run_parallel(jobs)):
            self.runs.append(run)
            results[source] = {domain: detail for domain, detail in answers.items() if detail}
        return results

    def keyed_report_job(self, source, key_name, domains, function):
        """A threat-feed job that first checks that the API key exists."""
        key = config.get_api_key(key_name)
        if key is None:
            return lambda: ({}, not_configured(source, "THREAT_INTEL", key_name))
        return lambda: ask_each(source, "THREAT_INTEL", domains, function, key)

    def check_domain_reputation(self, domain):
        """Is our own domain listed in malware / phishing feeds? Returns a list of reports."""
        results = self.threat_reports([domain], DOMAIN_FEEDS, "your domain")
        return [{"source": source, **found[domain]} for source, found in results.items() if domain in found]

    def brand_candidates(self, domain):
        """Live scans have no brand monitor list."""
        return []

    def check_lookalikes(self, domains):
        """For each candidate: is there a certificate, and which threat feeds report it?"""
        key = config.get_api_key("CERTSPOTTER_API_KEY")
        found, run = ask_each("Cert Spotter (lookalikes)", "CERT_TRANSPARENCY", domains, find_exact_certificates, key)
        self.runs.append(run)
        # Threat feeds are slow and limited, so only lookalikes that really exist (have a certificate) are checked.
        with_certificate = [domain for domain in domains if found.get(domain)][:MAX_THREAT_CHECKS]
        reports = self.threat_reports(with_certificate, LOOKALIKE_FEEDS, "lookalikes") if with_certificate else {}
        checks = {}
        for domain in domains:
            reported_by = [source for source, found_by_feed in reports.items() if domain in found_by_feed]
            checks[domain] = {"certificate": newest_certificate(found.get(domain) or []), "resolves": False,
                              "threatReports": len(reported_by), "reportedBy": reported_by}
        return checks


# Each feed check returns None (not reported) or {"detail": text, "active": still dangerous now?}.

def otx_detail(domain, key):
    """OTX report about a domain, or None."""
    count = otx.count_threat_reports(domain, key)
    return {"detail": f"Mentioned in {count} OTX threat reports.", "active": False} if count else None


def virustotal_detail(domain, key):
    """VirusTotal detections of a domain, or None."""
    count = virustotal.count_detections(domain, key)
    return {"detail": f"{count} antivirus engines flag it (VirusTotal).", "active": True} if count else None


def urlhaus_detail(domain, key):
    """URLhaus listing of a domain, or None."""
    result = urlhaus.check_host(domain, key)
    if result is None:
        return None
    return {"detail": f"URLhaus: {result['urls']} malicious URLs listed, {result['online']} still online.",
            "active": result["online"] > 0}


def pulsedive_detail(domain, key):
    """Pulsedive risk of a domain if it is medium or higher, or None."""
    risk = pulsedive.get_risk(domain, key)
    if risk not in pulsedive.RISKY_LEVELS:
        return None
    return {"detail": f"Pulsedive risk level: {risk}.", "active": risk in ("high", "critical")}


# (feed name, key in .env, function that returns a detail text or None)
DOMAIN_FEEDS = [("URLhaus", "URLHAUS_AUTH_KEY", urlhaus_detail), ("Pulsedive", "PULSEDIVE_API_KEY", pulsedive_detail)]
LOOKALIKE_FEEDS = DOMAIN_FEEDS + [("OTX", "OTX_API_KEY", otx_detail), ("VirusTotal", "VIRUSTOTAL_API_KEY", virustotal_detail)]


def newest_certificate(certificates):
    """The most recently issued certificate in short form, or None."""
    if not certificates:
        return None
    newest = max(certificates, key=lambda certificate: certificate["notBefore"] or "")
    return {"issuer": newest["issuer"], "issuedAt": newest["notBefore"], "provider": newest["provider"]}
