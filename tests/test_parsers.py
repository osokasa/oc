"""Each provider answer is turned into our common format. The samples are shortened real answers."""
from app.sources import censys, certspotter, cisa_kev, crtsh, netlas, nvd, otx, shodan, subfinder, urlhaus


def test_crtsh_removes_duplicates_and_reads_names():
    rows = [
        {"serial_number": "01ab", "issuer_name": "C=US, O=Let's Encrypt, CN=R3", "common_name": "example.com",
         "name_value": "example.com\nWWW.example.com", "not_before": "2026-09-26T22:49:11", "not_after": "2026-12-25T22:56:35"},
        {"serial_number": "01ab", "issuer_name": "C=US, O=Let's Encrypt, CN=R3", "common_name": "example.com",
         "name_value": "example.com", "not_before": "2026-09-26T22:49:11", "not_after": "2026-12-25T22:56:35"},
    ]
    certificates = crtsh.parse_certificates(rows)
    assert len(certificates) == 1
    assert certificates[0]["dnsNames"] == ["example.com", "www.example.com"]
    assert (certificates[0]["issuer"], certificates[0]["notBefore"]) == ("Let's Encrypt", "2026-09-26T22:49:11Z")


def test_certspotter():
    rows = [{"id": "172", "dns_names": ["*.example.com", "example.com"], "issuer": {"friendly_name": "Sectigo"},
             "not_before": "2026-01-15T00:00:00Z", "not_after": "2027-01-15T23:59:59Z"}]
    certificate = certspotter.parse_certificates(rows)[0]
    assert (certificate["serial"], certificate["issuer"], certificate["provider"]) == ("certspotter-172", "Sectigo", "Cert Spotter")


def test_netlas_domains_give_names_and_ips():
    items = [{"data": {"domain": "www.example.com", "a": ["203.0.113.1", "203.0.113.2"]}, "scan_label": "2026-10-21"},
             {"data": {"domain": "mail.example.com"}, "scan_label": "2026-10-21"},
             {"data": {"domain": "example.com.evil.net"}, "scan_label": "2026-10-21"}]
    hosts = netlas.parse_domains(items, "example.com")
    assert [(host["hostname"], host["ip"]) for host in hosts] == [
        ("www.example.com", "203.0.113.1"), ("www.example.com", "203.0.113.2"), ("mail.example.com", None)]
    assert hosts[0]["lastSeen"] == "2026-10-21T00:00:00Z"


def test_otx_passive_dns():
    body = {"passive_dns": [
        {"hostname": "svn.example.com", "address": "203.0.113.7", "record_type": "A", "last": "2026-12-04T20:04:28"},
        {"hostname": "other.net", "address": "203.0.113.8", "record_type": "A", "last": "2026-12-04T20:04:28"},
        {"hostname": "mail.example.com", "address": "mx.example.com", "record_type": "CNAME", "last": None},
    ]}
    hosts = otx.parse_passive_dns(body, "example.com")
    assert [(host["hostname"], host["ip"]) for host in hosts] == [("svn.example.com", "203.0.113.7"), ("mail.example.com", None)]


def test_shodan_host_reads_product_cves_time_and_hsts():
    body = {"data": [{"port": 443, "transport": "tcp", "product": "nginx", "version": "1.25", "http": {},
                      "data": "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=1", "vulns": {"CVE-2021-1": {}},
                      "timestamp": "2026-12-01T10:00:00.123456"}]}
    service = shodan.parse_host(body, "203.0.113.5")[0]
    assert (service["product"], service["cves"], service["observedAt"], service["hsts"]) == \
        ("nginx 1.25", ["CVE-2021-1"], "2026-12-01T10:00:00Z", True)


def test_internetdb_has_no_observation_time():
    services = shodan.parse_internetdb({"ports": [22, 443], "vulns": ["CVE-2023-38408"]}, "203.0.113.5")
    assert [service["port"] for service in services] == [22, 443]
    assert all(service["observedAt"] is None for service in services)


def test_censys_services_have_scan_times():
    body = {"result": {"resource": {"services": [{"port": 443, "protocol": "HTTP", "transport_protocol": "tcp",
                                                  "scan_time": "2026-12-05T02:46:34Z"}]}}}
    service = censys.parse_host(body, "203.0.113.5")[0]
    assert (service["port"], service["product"], service["observedAt"], service["provider"]) == \
        (443, "HTTP", "2026-12-05T02:46:34Z", "Censys")


def test_nvd_prefers_cvss_3_1():
    body = {"vulnerabilities": [{"cve": {
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0}}], "cvssMetricV2": [{"cvssData": {"baseScore": 9.3}}]},
        "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "Log4Shell"}],
    }}]}
    assert nvd.parse_cve(body) == {"score": 10.0, "summary": "Log4Shell"}
    assert nvd.parse_cve({"vulnerabilities": []}) is None


def test_cisa_kev_catalog():
    body = {"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"},
                                {"cveID": "CVE-2020-1", "dateAdded": "2022-01-01", "knownRansomwareCampaignUse": "Unknown"}]}
    catalog = cisa_kev.parse_catalog(body)
    assert catalog["CVE-2021-44228"] == {"dateAdded": "2021-12-10", "ransomware": True}
    assert catalog["CVE-2020-1"]["ransomware"] is False


def test_urlhaus_counts_online_urls():
    body = {"query_status": "ok", "url_count": "3", "urls": [{"url_status": "online"}, {"url_status": "offline"}]}
    assert urlhaus.parse_host(body) == {"urls": 3, "online": 1}
    assert urlhaus.parse_host({"query_status": "no_results"}) is None


def test_subfinder_output_is_filtered_to_our_domain():
    output = '{"host":"api.example.com","source":"crtsh"}\nnot json\n{"host":"evil-example.com"}\n{"host":"_dmarc.example.com"}'
    assert [host["hostname"] for host in subfinder.parse_output(output, "example.com")] == ["api.example.com"]
