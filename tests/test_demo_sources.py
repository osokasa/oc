"""The demo data must be fictional: reserved names and documentation IPs only."""
import ipaddress

import pytest

from app.sources.demo_sources import DEMO_FILES, DemoSources

DOCUMENTATION_NETWORKS = [ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def is_documentation_ip(ip):
    return any(ipaddress.ip_address(ip) in network for network in DOCUMENTATION_NETWORKS)


@pytest.mark.parametrize("domain", list(DEMO_FILES))
def test_demo_uses_only_reserved_names_and_ips(domain):
    for scan_number in (1, 2):
        sources = DemoSources(domain, scan_number)
        for certificate in sources.find_certificates(domain):
            assert all(name.endswith((".example", ".test")) for name in certificate["dnsNames"])
        for host in sources.find_hosts(domain):
            assert host["hostname"].endswith((".example", ".test"))
            assert host["ip"] is None or is_documentation_ip(host["ip"])
        assert all(candidate.endswith((".example", ".test")) for candidate in sources.data["lookalikeChecks"])


def test_northstar_second_round_has_new_data():
    first = {host["hostname"] for host in DemoSources("northstar.example", 1).find_hosts("northstar.example")}
    second = {host["hostname"] for host in DemoSources("northstar.example", 2).find_hosts("northstar.example")}
    assert second - first == {"staging.northstar.example", "dev-api.northstar.example", "db.northstar.example"}


def test_every_call_is_recorded_as_a_source_run():
    sources = DemoSources("northstar.example", 1)
    sources.find_certificates("northstar.example")
    sources.find_hosts("northstar.example")
    assert len(sources.runs) == 2 and all(run["status"] == "OK" for run in sources.runs)
