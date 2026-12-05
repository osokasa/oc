"""LiveSources with fake providers: no real request is ever made here."""
from app.sources import live_sources
from app.sources.http_client import SourceError
from app.sources.live_sources import LiveSources, is_public_ip


def statuses(sources):
    return {run["source"]: run["status"] for run in sources.runs}


def test_missing_keys_and_tools_are_reported_as_not_configured(monkeypatch):
    monkeypatch.setattr(live_sources.subfinder, "find_program", lambda: None)
    sources = LiveSources()
    assert sources.find_hosts("example.com") == []
    assert statuses(sources) == {"Netlas": "NOT_CONFIGURED", "OTX passive DNS": "NOT_CONFIGURED", "Subfinder": "NOT_CONFIGURED"}


def test_a_failing_provider_does_not_stop_the_others(monkeypatch):
    def broken(domain):
        raise SourceError("TIMEOUT", "The provider did not answer in time.")

    def working(domain, key):
        return [{"serial": "1", "commonName": domain, "dnsNames": [domain], "issuer": "CA",
                 "notBefore": "2026-01-01T00:00:00Z", "notAfter": "2027-01-01T00:00:00Z", "provider": "Cert Spotter"}]

    monkeypatch.setattr(live_sources.crtsh, "find_certificates", broken)
    monkeypatch.setattr(live_sources.certspotter, "find_certificates", working)
    sources = LiveSources()
    assert len(sources.find_certificates("example.com")) == 1
    assert statuses(sources) == {"crt.sh": "TIMEOUT", "Cert Spotter": "OK"}


def test_private_ips_are_never_looked_up(monkeypatch):
    asked = []
    monkeypatch.setattr(live_sources.shodan, "find_services", lambda ip, key: asked.append(ip) or [])
    LiveSources().find_services(["10.0.0.5", "127.0.0.1", "169.254.169.254", "8.8.8.8"])
    assert asked == ["8.8.8.8"]


def test_shodan_and_censys_both_report_services(monkeypatch):
    monkeypatch.setattr(live_sources.config, "get_api_key", lambda name: "test-key")
    monkeypatch.setattr(live_sources, "SHODAN_PAUSE_SECONDS", 0)
    monkeypatch.setattr(live_sources.shodan, "find_services", lambda ip, key: [{"ip": ip, "port": 443, "provider": "Shodan"}])
    monkeypatch.setattr(live_sources.censys, "find_services", lambda ip, key: [{"ip": ip, "port": 443, "provider": "Censys"}])
    services = LiveSources().find_services(["8.8.8.8"])
    assert sorted(service["provider"] for service in services) == ["Censys", "Shodan"]


def test_is_public_ip():
    assert is_public_ip("8.8.8.8")
    assert not is_public_ip("192.168.1.1")
    assert not is_public_ip("192.0.2.10")  # documentation range
    assert not is_public_ip("not-an-ip")


def test_lookalike_check_collects_certificate_and_threat_feeds(monkeypatch):
    certificate = {"serial": "1", "commonName": "brand-login.com", "dnsNames": ["brand-login.com"], "issuer": "CA",
                   "notBefore": "2026-11-01T00:00:00Z", "notAfter": "2027-01-01T00:00:00Z", "provider": "Cert Spotter"}
    monkeypatch.setattr(live_sources, "find_exact_certificates",
                        lambda domain, key: [certificate] if domain == "brand-login.com" else [])
    monkeypatch.setattr(live_sources.config, "get_api_key", lambda name: "test-key")
    monkeypatch.setattr(live_sources.otx, "count_threat_reports", lambda domain, key: 2)
    monkeypatch.setattr(live_sources.virustotal, "count_detections", lambda domain, key: 0)
    monkeypatch.setattr(live_sources.urlhaus, "check_host", lambda domain, key: {"urls": 1, "online": 1})
    monkeypatch.setattr(live_sources.pulsedive, "get_risk", lambda domain, key: "none")

    checks = LiveSources().check_lookalikes(["brand-login.com", "brand-pay.com"])
    assert checks["brand-login.com"]["certificate"]["issuedAt"] == "2026-11-01T00:00:00Z"
    assert sorted(checks["brand-login.com"]["reportedBy"]) == ["OTX", "URLhaus"]
    assert checks["brand-pay.com"] == {"certificate": None, "resolves": False, "threatReports": 0, "reportedBy": []}


def test_own_domain_reputation(monkeypatch):
    monkeypatch.setattr(live_sources.config, "get_api_key", lambda name: "test-key")
    monkeypatch.setattr(live_sources.urlhaus, "check_host", lambda domain, key: {"urls": 4, "online": 0})
    monkeypatch.setattr(live_sources.pulsedive, "get_risk", lambda domain, key: "high")
    reports = LiveSources().check_domain_reputation("example.com")
    assert [(report["source"], report["active"]) for report in reports] == [("URLhaus", False), ("Pulsedive", True)]
