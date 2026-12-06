"""JSON login, self-registration (admin approval) and user management."""
import sqlite3

from app import config
from app.core import database
from app.security.users import create_user, find_user
from conftest import PASSWORD, log_in, log_in_admin

NEW_PASSWORD = "New-Password-123"


def state(client):
    return client.get("/api/v1/auth/state").json()


def post(client, path, body=None, csrf=None, method="post"):
    headers = {"X-CSRF-Token": csrf} if csrf else {}
    return client.request(method.upper(), path, json=body, headers=headers)


def register(client, username="nigar", password=NEW_PASSWORD, note="SOC team", accept=True):
    data = state(client)
    body = {"username": username, "password": password, "note": note, "acceptTerms": accept,
            "termsVersion": data["termsVersion"]}
    return post(client, "/api/v1/auth/register", body, data["csrfToken"])


def json_login(client, username, password):
    return post(client, "/api/v1/auth/login", {"username": username, "password": password}, state(client)["csrfToken"])


def test_state_is_public_and_gives_a_csrf_token(client):
    data = state(client)
    assert len(data["csrfToken"]) == 32 and data["registrationOpen"] is True and data["user"] is None


def test_json_login_and_logout(client):
    create_user("rufat", PASSWORD, "admin")
    response = json_login(client, "rufat", PASSWORD)
    assert response.status_code == 200 and response.json()["role"] == "admin"
    csrf = response.json()["csrfToken"]
    assert client.get("/api/v1/session").status_code == 200
    assert post(client, "/api/v1/auth/logout").status_code == 403  # no CSRF header
    assert post(client, "/api/v1/auth/logout", csrf=csrf).status_code == 200
    assert client.get("/api/v1/session").status_code == 401


def test_login_without_csrf_and_wrong_password(client):
    create_user("rufat", PASSWORD, "admin")
    assert post(client, "/api/v1/auth/login", {"username": "rufat", "password": PASSWORD}).status_code == 403
    assert json_login(client, "rufat", "Wrong-Password-1").json()["code"] == "BAD_LOGIN"


def test_registration_creates_a_pending_viewer_that_cannot_log_in(client):
    response = register(client)
    assert response.status_code == 201 and response.json()["status"] == "pending"
    user = find_user("nigar")
    assert (user["role"], user["status"]) == ("viewer", "pending")
    # Right password: told to wait. Wrong password: the normal error (no hint that the name exists).
    assert json_login(client, "nigar", NEW_PASSWORD).json()["code"] == "ACCOUNT_PENDING"
    assert json_login(client, "nigar", "Wrong-Password-1").json()["code"] == "BAD_LOGIN"
    assert client.get("/api/v1/session").status_code == 401


def test_html_login_form_also_refuses_pending_accounts(client):
    register(client)
    from conftest import form_token
    token = form_token(client.get("/login").text)
    response = client.post("/login", data={"username": "nigar", "password": NEW_PASSWORD, "csrf": token})
    assert response.status_code == 403 and "waiting for an admin" in response.text


def test_registration_checks_input_and_can_be_turned_off(client, monkeypatch):
    assert register(client, password="short").json()["code"] == "INVALID_REGISTRATION"
    assert register(client, username="Bad Name!").status_code == 400
    assert register(client, note="x" * 300).status_code == 400  # longer than 200
    create_user("rufat", PASSWORD, "admin")
    assert "already exists" in register(client, username="rufat").json()["message"]
    monkeypatch.setattr(config, "ALLOW_REGISTRATION", False)
    assert register(client, username="other").json()["code"] == "REGISTRATION_CLOSED"
    assert state(client)["registrationOpen"] is False


def test_registration_is_rate_limited_per_address(client):
    for index in range(5):
        register(client, username=f"user{index}")
    assert register(client, username="user9").status_code == 429


def test_admin_approves_with_a_role_then_the_user_can_log_in(client):
    register(client)
    csrf = log_in_admin(client)
    pending = [item for item in client.get("/api/v1/users").json() if item["status"] == "pending"]
    assert [(item["username"], item["note"]) for item in pending] == [("nigar", "SOC team")]
    response = post(client, "/api/v1/users/nigar/approve", {"role": "analyst"}, csrf)
    assert response.status_code == 200
    assert post(client, "/api/v1/users/nigar/approve", {"role": "analyst"}, csrf).status_code == 400  # not pending
    client.cookies.clear()
    assert json_login(client, "nigar", NEW_PASSWORD).json()["role"] == "analyst"


def test_admin_rejects_changes_roles_and_creates_users(client):
    register(client, username="spam")
    csrf = log_in_admin(client)
    assert post(client, "/api/v1/users/spam", csrf=csrf, method="delete").status_code == 200
    assert find_user("spam") is None
    assert post(client, "/api/v1/users", {"username": "lala", "password": NEW_PASSWORD, "role": "viewer"}, csrf).status_code == 201
    assert post(client, "/api/v1/users/lala", {"role": "analyst"}, csrf, method="patch").status_code == 200
    assert find_user("lala")["role"] == "analyst"
    assert post(client, "/api/v1/users/nobody", {"role": "viewer"}, csrf, method="patch").status_code == 404
    assert post(client, "/api/v1/users/lala", {"role": "root"}, csrf, method="patch").status_code == 400


def test_the_last_admin_and_your_own_account_are_protected(client):
    csrf = log_in_admin(client)
    assert "own" in post(client, "/api/v1/users/rufat", csrf=csrf, method="delete").json()["message"]
    assert post(client, "/api/v1/users/rufat", {"role": "viewer"}, csrf, method="patch").status_code == 400
    create_user("second", PASSWORD, "admin")
    assert post(client, "/api/v1/users/second", {"role": "viewer"}, csrf, method="patch").status_code == 200


def test_only_admins_manage_users(client):
    csrf = log_in(client, "aysun", "analyst")
    assert client.get("/api/v1/users").status_code == 403
    assert post(client, "/api/v1/users", {"username": "x1x", "password": NEW_PASSWORD, "role": "admin"}, csrf).status_code == 403
    client.cookies.clear()
    assert client.get("/api/v1/users").status_code == 401


def test_removed_or_pending_account_loses_its_session(client):
    csrf = log_in_admin(client)
    create_user("temp", PASSWORD, "viewer")
    other = client.__class__(client.app)
    other_csrf = json_login(other, "temp", PASSWORD).json()["csrfToken"]
    assert other.get("/api/v1/session").status_code == 200 and other_csrf
    post(client, "/api/v1/users/temp", csrf=csrf, method="delete")
    assert other.get("/api/v1/session").status_code == 401


def test_old_database_gets_the_new_columns(tmp_path, monkeypatch):
    old = tmp_path / "old.db"
    connection = sqlite3.connect(old)
    connection.execute("CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, "
                       "role TEXT NOT NULL, created_at TEXT NOT NULL)")
    connection.execute("INSERT INTO users VALUES ('legacy', 'x', 'admin', '2026-01-01T00:00:00Z')")
    connection.commit()
    connection.close()
    monkeypatch.setattr(config, "DATABASE_FILE", str(old))
    database.create_tables()
    assert find_user("legacy")["status"] == "active"
