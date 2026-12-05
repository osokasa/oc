"""Dashboard pages: login needed, every view renders, search works, forms are protected."""
import pytest

from conftest import log_in, start_demo_scan

VIEWS = ["overview", "assets", "services", "certificates", "lookalikes", "findings", "changes"]


@pytest.mark.parametrize("url", ["/", "/scans/scan-x", "/scans/scan-x/assets", "/scans/scan-x/export/csv"])
def test_pages_need_login(client, url):
    response = client.get(url, follow_redirects=False)
    assert (response.status_code, response.headers["location"]) == (303, "/login")


def test_scan_form_starts_a_scan_and_opens_it(client):
    csrf = log_in(client, "rufat", "admin")
    response = client.post("/scans", data={"root_domain": "northstar.example", "csrf": csrf}, follow_redirects=False)
    assert response.status_code == 303
    assert "Remote access exposed" in client.get(response.headers["location"]).text


def test_form_without_csrf_token_is_refused(client):
    log_in(client, "kenan", "analyst")
    assert client.post("/scans", data={"root_domain": "northstar.example", "csrf": "forged"}).status_code == 403


def test_viewer_sees_no_scan_form_and_cannot_post_it(client):
    csrf = log_in(client, "guest", "viewer")
    assert "Start passive scan" not in client.get("/").text
    assert client.post("/scans", data={"root_domain": "northstar.example", "csrf": csrf}).status_code == 403


def test_every_view_renders_for_every_demo(client):
    csrf = log_in(client, "rufat", "admin")
    for domain in ["northstar.example", "lumorabank.test", "selviaclinic.test", "zirvon.test"]:
        scan_id = start_demo_scan(client, csrf, domain)
        for view in VIEWS:
            page = client.get(f"/scans/{scan_id}/{view}")
            assert page.status_code == 200, (domain, view)
            assert domain in page.text


def test_overview_shows_findings_and_data_quality_notes(client):
    csrf = log_in(client, "rufat", "admin")
    page = client.get(f"/scans/{start_demo_scan(client, csrf, 'lumorabank.test')}").text
    assert "Remote access exposed on api.lumorabank.test" in page
    assert "internal scan" in page and "DEMO DATA" in page


def test_search_filters_rows(client):
    csrf = log_in(client, "rufat", "admin")
    scan_id = start_demo_scan(client, csrf)
    page = client.get(f"/scans/{scan_id}/assets?q=admin").text
    assert "admin.northstar.example" in page and "mail.northstar.example" not in page


def test_html_in_data_is_escaped(client):
    csrf = log_in(client, "rufat", "admin")
    page = client.post("/scans", data={"root_domain": "<script>alert(1)</script>", "csrf": csrf}).text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page


def test_unknown_view_is_404(client):
    csrf = log_in(client, "rufat", "admin")
    assert client.get(f"/scans/{start_demo_scan(client, csrf)}/secrets").status_code == 404


def test_exports(client):
    csrf = log_in(client, "rufat", "admin")
    scan_id = start_demo_scan(client, csrf)
    assert client.get(f"/scans/{scan_id}/export/json").json()["scan"]["id"] == scan_id
    csv_text = client.get(f"/scans/{scan_id}/export/csv").text
    assert csv_text.startswith("severity,risk,confidence")
