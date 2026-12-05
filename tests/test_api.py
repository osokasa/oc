"""JSON API tests with the demo domain (no network)."""
from app.core import database
from app.core.scan_runner import new_scan_job
from conftest import log_in


def start(client, csrf, domain="northstar.example", mode="PASSIVE"):
    return client.post("/api/v1/scans", json={"rootDomain": domain, "mode": mode}, headers={"X-CSRF-Token": csrf})


def test_demo_scan_runs_and_returns_results(client):
    csrf = log_in(client, "kenan", "analyst")
    response = start(client, csrf)
    assert response.status_code == 202
    job = response.json()
    assert (job["status"], job["startedBy"]) == ("RUNNING", "kenan")
    # The test client waits for the background scan, so it is finished now.
    assert client.get(f"/api/v1/scans/{job['id']}").json()["status"] == "COMPLETED"
    results = client.get(f"/api/v1/scans/{job['id']}/results").json()
    assert results["scan"]["dataOrigin"] == "SYNTHETIC"
    assert len(results["assets"]) > 5 and len(results["services"]) > 3 and len(results["certificates"]) > 3
    scores = [finding["riskScore"] for finding in results["findings"]]
    assert scores == sorted(scores, reverse=True)
    assert client.get("/api/v1/scans").json()[0]["id"] == job["id"]


def test_post_without_csrf_header_is_refused(client):
    log_in(client, "kenan", "analyst")
    assert client.post("/api/v1/scans", json={"rootDomain": "northstar.example"}).status_code == 403


def test_bad_input_is_rejected(client):
    csrf = log_in(client, "kenan", "analyst")
    assert start(client, csrf, domain="https://example.com/login").json()["code"] == "INVALID_DOMAIN"
    assert start(client, csrf, mode="ACTIVE").json()["code"] == "ACTIVE_SCAN_DISABLED"
    assert start(client, csrf, domain="a" * 300).json()["code"] == "INVALID_REQUEST"
    response = client.post("/api/v1/scans", json={}, headers={"X-CSRF-Token": csrf})
    assert (response.status_code, response.json()["code"]) == (400, "INVALID_REQUEST")


def test_second_scan_of_a_running_domain_is_refused(client):
    csrf = log_in(client, "kenan", "analyst")
    database.save_job(new_scan_job("northstar.example", [], "kenan"))  # status RUNNING
    assert start(client, csrf).json()["code"] == "SCAN_IN_PROGRESS"


def test_unknown_scan_is_404(client):
    log_in(client, "kenan", "viewer")
    assert client.get("/api/v1/scans/scan-doesnotexist").status_code == 404
    assert client.get("/api/v1/scans/scan-doesnotexist/results").status_code == 404
