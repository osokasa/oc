"""Admin panel: scan list with summaries, deleting scans."""
from app.core import database
from app.core.scan_runner import new_scan_job
from conftest import log_in, start_demo_scan


def delete(client, scan_id, csrf):
    return client.delete(f"/api/v1/admin/scans/{scan_id}", headers={"X-CSRF-Token": csrf})


def test_list_gives_summaries_and_totals(client):
    csrf = log_in(client, "rufat", "admin")
    first = start_demo_scan(client, csrf, "northstar.example")
    start_demo_scan(client, csrf, "lumorabank.test")
    database.save_job(new_scan_job("zirvon.test", [], "rufat"))  # still running
    data = client.get("/api/v1/admin/scans").json()
    stats = data["stats"]
    assert (stats["total"], stats["running"], stats["domains"], stats["users"], stats["lastWeek"]) == (3, 1, 3, 1, 3)
    assert stats["completed"] + stats["partial"] + stats["failed"] == 2
    row = next(item for item in data["scans"] if item["id"] == first)
    results = client.get(f"/api/v1/scans/{first}/results").json()
    assert row["findings"] == len(results["findings"]) and row["assets"] == len(results["assets"])
    assert row["decisions"] == len(results["decision"]["queue"])
    assert row["maxRisk"] == results["findings"][0]["riskScore"] and row["durationSeconds"] >= 0
    running = next(item for item in data["scans"] if item["status"] == "RUNNING")
    assert (running["findings"], running["maxRisk"], running["durationSeconds"]) == (0, None, None)


def test_delete_one_scan(client):
    csrf = log_in(client, "rufat", "admin")
    scan_id = start_demo_scan(client, csrf)
    assert client.delete(f"/api/v1/admin/scans/{scan_id}").status_code == 403  # no CSRF header
    assert delete(client, scan_id, csrf).json() == {"status": "deleted"}
    assert client.get(f"/api/v1/scans/{scan_id}").status_code == 404
    assert delete(client, scan_id, csrf).json()["code"] == "NOT_FOUND"


def test_running_scan_is_never_deleted(client):
    csrf = log_in(client, "rufat", "admin")
    job = new_scan_job("zirvon.test", [], "rufat")
    database.save_job(job)
    response = delete(client, job["id"], csrf)
    assert (response.status_code, response.json()["code"]) == (409, "SCAN_RUNNING")
    assert client.get(f"/api/v1/scans/{job['id']}").json()["status"] == "RUNNING"


def test_bulk_delete_reports_each_id(client):
    csrf = log_in(client, "rufat", "admin")
    done = start_demo_scan(client, csrf)
    job = new_scan_job("zirvon.test", [], "rufat")
    database.save_job(job)
    response = client.post("/api/v1/admin/scans/delete", json={"ids": [done, done, job["id"], "scan-nope"]},
                           headers={"X-CSRF-Token": csrf})
    assert response.json() == {"deleted": [done], "running": [job["id"]], "missing": ["scan-nope"]}
    too_many = client.post("/api/v1/admin/scans/delete", json={"ids": ["x"] * 101}, headers={"X-CSRF-Token": csrf})
    assert too_many.status_code == 400


def test_only_admins_see_or_delete_scans(client):
    csrf = log_in(client, "aysun", "analyst")
    scan_id = start_demo_scan(client, csrf)
    assert client.get("/api/v1/admin/scans").status_code == 403
    assert delete(client, scan_id, csrf).status_code == 403
    client.cookies.clear()
    assert client.get("/api/v1/admin/scans").status_code == 401
