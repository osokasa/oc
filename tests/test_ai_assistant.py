"""AI assistant tests. Groq is replaced by a fake, so no request leaves the computer."""
from app.ai import assistant
from conftest import log_in, start_demo_scan


def test_without_key_the_assistant_says_how_to_enable_it(client):
    csrf = log_in(client, "rufat", "admin")
    scan_id = start_demo_scan(client, csrf)
    response = client.post(f"/api/v1/scans/{scan_id}/ai-summary", json={}, headers={"X-CSRF-Token": csrf})
    assert (response.status_code, response.json()["code"]) == (503, "AI_NOT_CONFIGURED")


def test_summary_uses_only_scan_data_and_is_saved(client, monkeypatch):
    sent = {}

    def fake_groq(messages, api_key):
        sent["messages"] = messages
        return "Summary: fix the RDP server first."

    monkeypatch.setattr(assistant.config, "get_api_key", lambda name: "test-key")
    monkeypatch.setattr(assistant, "ask_groq", fake_groq)
    csrf = log_in(client, "rufat", "admin")
    scan_id = start_demo_scan(client, csrf)
    client.post(f"/scans/{scan_id}/ai", data={"language": "az", "csrf": csrf})

    page = client.get(f"/scans/{scan_id}").text
    assert "fix the RDP server first" in page
    scan_text = sent["messages"][1]["content"]
    assert "Domain: northstar.example" in scan_text and "test-key" not in scan_text
    assert "Azerbaijani" in sent["messages"][0]["content"]


def test_viewer_cannot_use_the_ai(client):
    csrf = log_in(client, "guest", "viewer")
    assert client.post("/scans/scan-x/ai", data={"language": "en", "csrf": csrf}).status_code == 403
