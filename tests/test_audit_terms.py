"""Activity log, terms of use, the admin panel lock and the per-user scan history."""
from datetime import timedelta

from app import config
from app.core import database
from app.core.time_utils import now_utc, to_iso
from app.security import audit, sessions
from app.security.users import approve_user, create_user
from conftest import PASSWORD, log_in, log_in_admin, start_demo_scan

NEW_PASSWORD = "New-Password-123"


def state(client):
    return client.get("/api/v1/auth/state").json()


def send(client, method, path, body=None, csrf=None):
    return client.request(method, path, json=body, headers={"X-CSRF-Token": csrf} if csrf else {})


def register(client, name="nigar", accept=True, version=None):
    data = state(client)
    body = {"username": name, "password": NEW_PASSWORD, "note": "", "acceptTerms": accept,
            "termsVersion": data["termsVersion"] if version is None else version}
    return send(client, "POST", "/api/v1/auth/register", body, data["csrfToken"])


def read_log(client, csrf=None, **filters):
    query = "&".join(f"{key}={value}" for key, value in {"reason": "SECURITY_REVIEW", **filters}.items())
    return client.get(f"/api/v1/admin/audit?{query}")


def test_registration_needs_the_terms(client):
    assert register(client, accept=False).json()["code"] == "TERMS_REQUIRED"
    assert register(client, version="1999-01-01").json()["code"] == "TERMS_REQUIRED"
    assert register(client).status_code == 201
    approve_user("nigar", "viewer")
    data = send(client, "POST", "/api/v1/auth/login", {"username": "nigar", "password": NEW_PASSWORD},
                state(client)["csrfToken"]).json()
    assert data["termsAccepted"] is True


def test_accounts_made_by_an_admin_accept_the_terms_at_first_login(client):
    csrf = log_in(client, "kenan", "analyst")
    assert client.get("/api/v1/session").json()["termsAccepted"] is False
    assert send(client, "POST", "/api/v1/auth/accept-terms", {"termsVersion": "old"}, csrf).status_code == 409
    assert send(client, "POST", "/api/v1/auth/accept-terms", {"termsVersion": config.TERMS_VERSION}, csrf).status_code == 200
    assert client.get("/api/v1/session").json()["termsAccepted"] is True
    assert [entry["action"] for entry in client.get("/api/v1/me/activity").json()][0] == "TERMS_ACCEPTED"


def test_admin_panel_needs_the_password_again(client, monkeypatch):
    csrf = log_in(client, "rufat", "admin")
    for path in ("/api/v1/admin/scans", "/api/v1/users", "/api/v1/admin/audit?reason=SECURITY_REVIEW"):
        assert client.get(path).json()["code"] == "ADMIN_LOCKED"
    assert client.get("/api/v1/session").json()["adminUnlockedUntil"] is None
    wrong = send(client, "POST", "/api/v1/admin/unlock", {"password": "Wrong-Password-9"}, csrf)
    assert (wrong.status_code, wrong.json()["code"]) == (401, "BAD_PASSWORD")
    assert send(client, "POST", "/api/v1/admin/unlock", {"password": PASSWORD}).status_code == 403  # CSRF
    assert send(client, "POST", "/api/v1/admin/unlock", {"password": PASSWORD}, csrf).status_code == 200
    assert client.get("/api/v1/admin/scans").status_code == 200
    assert client.get("/api/v1/session").json()["adminUnlockedUntil"] > now_utc().timestamp()
    real_now = sessions.now_utc
    monkeypatch.setattr(sessions, "now_utc", lambda: real_now() + timedelta(minutes=config.ADMIN_UNLOCK_MINUTES + 1))
    assert client.get("/api/v1/admin/scans").json()["code"] == "ADMIN_LOCKED"
    monkeypatch.setattr(sessions, "now_utc", real_now)
    assert send(client, "POST", "/api/v1/admin/lock", None, csrf).status_code == 200
    assert client.get("/api/v1/admin/scans").json()["code"] == "ADMIN_LOCKED"


def test_others_cannot_enter_and_are_logged(client):
    csrf = log_in(client, "aysun", "analyst")
    assert send(client, "POST", "/api/v1/admin/unlock", {"password": PASSWORD}, csrf).status_code == 403
    assert client.get("/api/v1/admin/scans").status_code == 403
    denied = [entry for entry in audit.entries(username="aysun") if entry["action"] == "ACCESS_DENIED"]
    assert {entry["target"] for entry in denied} == {"/api/v1/admin/unlock", "/api/v1/admin/scans"}
    assert all(entry["outcome"] == "denied" and entry["detail"] == "role analyst" for entry in denied)


def test_the_log_records_actions_but_never_passwords(client):
    csrf = log_in_admin(client)
    start_demo_scan(client, csrf)
    send(client, "POST", "/api/v1/scans", {"rootDomain": "https://bad/x"}, csrf)
    client.cookies.clear()
    token = state(client)["csrfToken"]
    send(client, "POST", "/api/v1/auth/login", {"username": PASSWORD, "password": "x"}, token)  # name field = password
    client.cookies.clear()
    csrf = log_in_admin(client, "rufat2")
    data = read_log(client).json()
    actions = [entry["action"] for entry in data["entries"]]
    for expected in ("LOGIN_OK", "ADMIN_UNLOCK", "SCAN_STARTED", "SCAN_REFUSED", "LOGIN_FAILED", "AUDIT_VIEWED"):
        assert expected in actions, expected
    failed = next(entry for entry in data["entries"] if entry["action"] == "LOGIN_FAILED")
    assert failed["username"] == "" and failed["outcome"] == "failed"
    everything = str(audit.entries(limit=1000))
    assert PASSWORD not in everything and NEW_PASSWORD not in everything
    assert data["retentionDays"] == config.AUDIT_RETENTION_DAYS and "rufat" in data["users"]


def test_reading_the_log_needs_a_reason_and_is_logged_once(client):
    log_in_admin(client)
    assert client.get("/api/v1/admin/audit").json()["code"] == "REASON_REQUIRED"
    assert client.get("/api/v1/admin/audit?reason=CURIOUS").json()["code"] == "REASON_REQUIRED"
    read_log(client, note="ticket-42")
    read_log(client, action="LOGIN_OK")  # a filter change: no second entry
    read_log(client, reason="USER_REQUEST")
    views = [entry["detail"] for entry in audit.entries(action="AUDIT_VIEWED")]
    assert sorted(views) == ["SECURITY_REVIEW ticket-42", "USER_REQUEST"]
    assert {entry["action"] for entry in read_log(client, action="LOGIN_OK").json()["entries"]} == {"LOGIN_OK"}


def test_users_see_only_their_own_activity(client):
    log_in(client, "aysun", "analyst")
    client.cookies.clear()
    log_in(client, "kenan", "viewer")
    mine = client.get("/api/v1/me/activity").json()
    assert mine and {entry["username"] for entry in mine} == {"kenan"}


def test_old_entries_are_deleted(client):
    old = to_iso(now_utc() - timedelta(days=config.AUDIT_RETENTION_DAYS + 1))
    database.run_sql("INSERT INTO audit_log (at, username, action) VALUES (?, 'x', 'LOGIN_OK')", (old,))
    audit.record(None, "LOGIN_OK", username="y")
    assert audit.prune() == 1
    assert [entry["username"] for entry in audit.entries()] == ["y"]


def test_scan_history_of_one_user(client):
    csrf = log_in(client, "aysun", "analyst")
    mine = start_demo_scan(client, csrf)
    client.cookies.clear()
    csrf = log_in(client, "kenan", "analyst")
    start_demo_scan(client, csrf, "lumorabank.test")
    assert [job["startedBy"] for job in client.get("/api/v1/scans?mine=true").json()] == ["kenan"]
    assert len(client.get("/api/v1/scans").json()) == 2
    assert mine in [job["id"] for job in client.get("/api/v1/scans").json()]
    assert client.get("/api/v1/scans?limit=500").status_code == 400


def test_admin_user_list_shows_terms(client):
    log_in_admin(client)
    create_user("lala", PASSWORD, "viewer")
    rows = {row["username"]: row for row in client.get("/api/v1/users").json()}
    assert rows["lala"]["termsAccepted"] is False and rows["lala"]["termsAcceptedAt"] is None
