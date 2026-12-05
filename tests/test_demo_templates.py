"""The team's template files in demo_data/ (lumorabank, selviaclinic, zirvon) checked end to end.

zirvon.json writes its own expected answers in "expected_for_review_only"; they are checked here.
"""
import json

from app import config
from app.core import database
from conftest import log_in, start_demo_scan


def scan(client, csrf, domain):
    return database.get_results(start_demo_scan(client, csrf, domain))


def test_zirvon_expected_results(client):
    expected = json.loads((config.DEMO_FOLDER / "zirvon.json").read_text(encoding="utf-8"))["expected_for_review_only"]
    csrf = log_in(client, "aysun", "analyst")
    scan(client, csrf, "zirvon.test")      # run-01 = baseline
    latest = scan(client, csrf, "zirvon.test")  # run-02

    owned = [asset for asset in latest["assets"] if asset["assetType"] == "SUBDOMAIN" and asset["ownership"] != "THIRD_PARTY"]
    assert len(owned) == expected["owned_subdomains_latest_run"]
    https = [service for service in latest["services"] if service["port"] == 443]
    assert len(https) == expected["owned_https_services_latest_run"]
    external = [item["domain"] for item in latest["lookalikes"] if item["candidateStatus"] != "UNVERIFIED"]
    assert external == expected["external_lookalikes_latest_run"]

    new_hosts = sorted(alert["target"] for alert in latest["alerts"] if alert["type"] == "NEW_ASSET")
    assert new_hosts == sorted(expected["new_owned_hosts_after_baseline"])
    new_certificates = [alert["target"] for alert in latest["alerts"] if alert["type"] == "NEW_CERTIFICATE"]
    assert len(new_certificates) == len(expected["new_ct_ids_after_baseline"])
    evidence = [alert["target"] for alert in latest["alerts"] if alert["type"] == "LOOKALIKE_EVIDENCE"]
    assert evidence == [expected["lookalike_started_resolving"]]
    hsts = [alert["target"] for alert in latest["alerts"] if alert["type"] == "SECURITY_HEADER"]
    assert hsts == [expected["hsts_added_on"] + ":443"]

    replay = scan(client, csrf, "zirvon.test")  # run-02 again
    assert len(replay["alerts"]) == expected["new_alerts_on_replay_of_same_run"]


def test_lumorabank_covers_every_review_reason(client):
    csrf = log_in(client, "aysun", "analyst")
    results = scan(client, csrf, "lumorabank.test")
    assets = {asset["hostname"]: asset for asset in results["assets"]}
    assert assets["pay.lumora-pay.test"]["ownership"] == "ALIAS"
    assert assets["partner-gateway.vendorcloud.test"]["ownership"] == "THIRD_PARTY"
    assert assets["*.lumorabank.test"]["assetType"] == "WILDCARD"
    assert "www.lumorabank.test" in assets  # the upper-case name in the certificate was normalized

    services = {service["id"]: service for service in results["services"]}
    assert "svc-pay.lumora-pay.test-443" not in services        # internal scan, ignored
    assert services["svc-portal.lumorabank.test-8080"]["observedAt"] is None  # future time dropped
    assert services["svc-legacy.lumorabank.test-80"]["freshness"] == "UNKNOWN"  # no time at all
    assert services["svc-www.lumorabank.test-443"]["observationConfidence"] == 0.8  # duplicates merged, best kept
    assert len(results["notes"]) == 5

    lookalikes = {item["domain"]: item for item in results["lookalikes"]}
    assert lookalikes["lumorabank-login.test"]["candidateStatus"] == "EXISTS"
    assert "lumora-pay.test" not in lookalikes  # approved alias, not a lookalike


def test_selviaclinic_medical_imaging_is_high(client):
    csrf = log_in(client, "aysun", "analyst")
    results = scan(client, csrf, "selviaclinic.test")
    findings = {finding["target"]: finding for finding in results["findings"]}
    assert findings["pacs.selviaclinic.test:104"]["severity"] == "HIGH"
    assert findings["selviaclinic-randevu.test"]["category"] == "LOOKALIKE_DOMAIN"
    assert "shared.hostingco.test:443" not in findings  # third party: not scored as ours
