"""Change alerts between two scans of the same domain."""
from datetime import datetime, timezone

from app.core import database
from app.core.changes import compare_scans
from conftest import log_in, start_demo_scan


def results_of(client, csrf, domain):
    return database.get_results(start_demo_scan(client, csrf, domain))


def test_first_scan_has_nothing_to_compare(client):
    csrf = log_in(client, "kenan", "analyst")
    first = results_of(client, csrf, "northstar.example")
    assert first["comparedWithScanId"] is None and first["alerts"] == []


def test_second_scan_reports_changes(client):
    csrf = log_in(client, "kenan", "analyst")
    first = results_of(client, csrf, "northstar.example")
    second = results_of(client, csrf, "northstar.example")
    assert second["comparedWithScanId"] == first["scan"]["id"]
    types = [alert["type"] for alert in second["alerts"]]
    for expected in ["NEW_ASSET", "NEW_SERVICE", "CHANGED_SERVICE", "NEW_CERTIFICATE", "RISK_INCREASED",
                     "REMOVED_ASSET", "REMOVED_SERVICE", "LOOKALIKE_EVIDENCE"]:
        assert expected in types
    assert types.count("NEW_CERTIFICATE") == 1  # only the really new one


def test_new_service_gets_rule_r9(client):
    csrf = log_in(client, "kenan", "analyst")
    results_of(client, csrf, "northstar.example")
    second = results_of(client, csrf, "northstar.example")
    redis = next(finding for finding in second["findings"] if finding["target"] == "db.northstar.example:6379")
    assert "R9" in [hit["ruleId"] for hit in redis["ruleHits"]]


def test_same_data_twice_gives_no_alerts(client):
    csrf = log_in(client, "kenan", "analyst")
    for _ in range(2):
        results_of(client, csrf, "northstar.example")
    third = results_of(client, csrf, "northstar.example")  # the demo repeats its last scan
    assert third["alerts"] == []


def test_missing_asset_with_a_down_source_is_unconfirmed():
    previous = {"assets": [{"hostname": "old.example.com", "sources": ["OTX passive DNS"], "id": "asset-old.example.com"}],
                "services": [], "certificates": [], "lookalikes": [], "findings": []}
    current = {"assets": [], "services": [], "certificates": [], "lookalikes": [], "findings": []}
    runs = [{"source": "OTX passive DNS", "kind": "PASSIVE_DNS", "status": "TIMEOUT", "detail": None}]
    alerts = compare_scans(previous, current, runs, datetime(2026, 12, 5, tzinfo=timezone.utc))
    assert [alert["type"] for alert in alerts] == ["UNCONFIRMED"]
