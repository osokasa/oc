"""Tests for assets.py, certificates.py and services.py."""
from datetime import datetime, timezone

from app.core.assets import build_assets
from app.core.certificates import build_certificates
from app.core.services import build_services

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
SEEN = "2026-12-05T12:00:00Z"


def certificate(names, provider="crt.sh", not_before="2026-11-01T00:00:00Z", not_after="2027-02-01T00:00:00Z", serial="1"):
    return {"serial": serial, "commonName": names[0], "dnsNames": names, "issuer": "Test CA",
            "notBefore": not_before, "notAfter": not_after, "provider": provider}


def host(name, ip, provider="Netlas"):
    return {"hostname": name, "ip": ip, "provider": provider, "lastSeen": SEEN}


def raw_service(port, ip="203.0.113.9", hostname=None, observed_at="2026-12-01T00:00:00Z", **extra):
    return {"ip": ip, "hostname": hostname, "port": port, "transport": "tcp", "product": "Test", "cves": [],
            "observedAt": observed_at, "provider": "Shodan", **extra}


def by_name(items, key="hostname"):
    return {item[key]: item for item in items}


def assets_for(certificates=(), hosts=(), aliases=()):
    assets, _ = build_assets("example.com", list(aliases), list(certificates), list(hosts), SEEN)
    return assets


def services_for(raw, assets, exploited=None):
    services, notes = build_services(raw, assets, {}, exploited or {}, {}, NOW)
    return by_name(services, "id"), notes


def test_one_name_from_two_sources_is_one_confirmed_asset():
    www = by_name(assets_for([certificate(["www.example.com"])], [host("www.example.com", "203.0.113.5")]))["www.example.com"]
    assert www["relationshipStatus"] == "CONFIRMED"
    assert www["sources"] == ["crt.sh", "Netlas"]
    assert www["ipAddresses"] == ["203.0.113.5"]


def test_root_domain_first_and_wildcard_is_not_a_host():
    assets = assets_for([certificate(["*.cdn.example.com", "www.example.com"])])
    assert assets[0]["assetType"] == "ROOT_DOMAIN"
    assert by_name(assets)["*.cdn.example.com"]["relationshipStatus"] == "UNVERIFIED"


def test_ownership_levels():
    assets = by_name(assets_for([certificate(["dev.example.com", "gateway.vendor.test"])],
                                [host("pay.example-pay.com", "203.0.113.7")], aliases=["example-pay.com"]))
    assert assets["dev.example.com"]["ownership"] == "OWNED"
    assert assets["pay.example-pay.com"]["ownership"] == "ALIAS"
    assert assets["gateway.vendor.test"]["ownership"] == "THIRD_PARTY"


def test_certificate_without_our_names_adds_no_asset():
    assets = by_name(assets_for([certificate(["example-login.test", "www.example-login.test"])]))
    assert list(assets) == ["example.com"]


def test_big_shared_cdn_certificate_does_not_add_third_parties():
    names = ["www.example.com"] + [f"customer{number}.test" for number in range(20)]
    assert list(by_name(assets_for([certificate(names)]))) == ["example.com", "www.example.com"]


def test_same_certificate_from_two_providers_is_merged():
    certificates = build_certificates([certificate(["a.example.com"]), certificate(["a.example.com"], provider="Cert Spotter")],
                                      "example.com", [], NOW)
    assert len(certificates) == 1
    assert certificates[0]["providers"] == ["crt.sh", "Cert Spotter"]


def test_certificate_status_and_relation():
    items = [certificate(["a.example.com"], not_after="2026-11-01T00:00:00Z", serial="a"),
             certificate(["b.example.com"], not_after="2026-12-20T00:00:00Z", serial="b"),
             certificate(["c.example.com"], serial="c"),
             certificate(["lookalike.test"], not_before=None, not_after=None, serial="d")]
    result = by_name(build_certificates(items, "example.com", [], NOW), "commonName")
    assert [result[name]["status"] for name in ("a.example.com", "b.example.com", "c.example.com", "lookalike.test")] == \
        ["EXPIRED", "EXPIRING_SOON", "VALID", "UNKNOWN"]
    assert result["lookalike.test"]["relation"] == "OTHER"


def test_services_freshness_context_and_scores():
    assets = assets_for(hosts=[host("db.example.com", "203.0.113.9")])
    raw = [raw_service(6379), raw_service(22, observed_at=None, cves=["CVE-1"]), raw_service(445, observed_at="2026-09-01T00:00:00Z")]
    services, notes = build_services(raw, assets, {"CVE-1": {"score": 9.8}}, {"CVE-1": {"ransomware": False}}, {"203.0.113.9": 80}, NOW)
    found = by_name(services, "port")
    assert (found[6379]["freshness"], found[6379]["context"]) == ("FRESH", "database")
    assert (found[22]["freshness"], found[22]["worstCvss"], found[22]["exploitedCves"]) == ("UNKNOWN", 9.8, ["CVE-1"])
    assert (found[445]["freshness"], found[445]["context"]) == ("STALE", "file_sharing")
    assert found[6379]["abuseScore"] == 80


def test_cleaning_internal_duplicate_and_future_observations():
    assets = assets_for(hosts=[host("app.example.com", None, provider="Asset inventory")])
    raw = [raw_service(443, ip=None, hostname="app.example.com", confidence="medium"),
           raw_service(443, ip=None, hostname="app.example.com", confidence="high", observed_at="2026-12-03T00:00:00Z"),
           raw_service(8443, ip=None, hostname="app.example.com", observed_at="2026-12-09T00:00:00Z"),
           raw_service(80, ip=None, hostname="app.example.com", exposure="internal")]
    services, notes = services_for(raw, assets)
    assert sorted(services) == ["svc-app.example.com-443", "svc-app.example.com-8443"]
    merged = services["svc-app.example.com-443"]
    assert (merged["observationConfidence"], merged["observedAt"]) == (0.8, "2026-12-03T00:00:00Z")
    assert services["svc-app.example.com-8443"]["observedAt"] is None  # the future time was dropped
    assert len(notes) == 4  # internal, duplicate, future, no time


def test_service_on_unknown_ip_is_skipped_and_shared_ip_is_indirect():
    assert services_for([raw_service(80, ip="203.0.113.50")], assets_for())[0] == {}
    shared = assets_for(hosts=[host(f"site{number}.example.com", "203.0.113.1") for number in range(5)])
    services, _ = services_for([raw_service(443, ip="203.0.113.1")], shared)
    assert list(services.values())[0]["attribution"] == "INDIRECT"
