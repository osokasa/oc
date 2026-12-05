"""Helpers of the dashboard pages: labels, times, search, CSV export."""
from app.web.view_helpers import findings_csv, label, rows_for_view, safe_cell, short_time

RESULTS = {
    "assets": [{"hostname": "admin.example.com", "assetType": "SUBDOMAIN", "ownership": "OWNED", "sources": [], "ipAddresses": []},
               {"hostname": "mail.example.com", "assetType": "SUBDOMAIN", "ownership": "OWNED", "sources": [], "ipAddresses": []}],
    "findings": [{"title": "RDP exposed", "target": "a", "category": "EXPOSED_SERVICE", "reasons": [], "severity": "HIGH"},
                 {"title": "Old admin", "target": "b", "category": "EXPOSED_SERVICE", "reasons": [], "severity": "MEDIUM"}],
}


def test_labels_and_times():
    assert label("THIRD_PARTY") == "Third party"
    assert label("SOMETHING_NEW") == "SOMETHING_NEW"
    assert short_time("2026-12-05T10:30:00Z") == "2026-12-05 10:30 UTC"
    assert short_time(None) == "Unknown"


def test_search_and_severity_filter():
    assert [row["hostname"] for row in rows_for_view(RESULTS, "assets", "ADMIN")] == ["admin.example.com"]
    assert [row["title"] for row in rows_for_view(RESULTS, "findings", "", "MEDIUM")] == ["Old admin"]
    assert rows_for_view(RESULTS, "overview", "x") == []


def test_csv_cells_cannot_start_a_formula():
    assert safe_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert safe_cell("ok") == "ok"
    row = findings_csv({"findings": [{"severity": "LOW", "riskScore": 1, "confidenceScore": 0.5, "category": "X",
                                      "title": "@evil", "target": "t", "status": "OPEN", "recommendedAction": "a"}]})
    assert "'@evil" in row
