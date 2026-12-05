"""Security checklist tests: passwords, login, roles, CSRF, rate limits, headers."""
import pytest

from app.security.passwords import hash_password, password_problem, verify_password
from app.security.rate_limit import RateLimiter
from app.security.users import check_login, create_user
from conftest import PASSWORD, form_token, log_in


def test_password_is_stored_as_salted_hash():
    stored = hash_password("Correct-Horse-1")
    assert "Correct-Horse-1" not in stored and stored.startswith("scrypt$")
    assert hash_password("Correct-Horse-1") != stored  # a new random salt every time
    assert verify_password("Correct-Horse-1", stored)
    assert not verify_password("wrong", stored)


@pytest.mark.parametrize("password", ["short1A", "alllowercase123", "ALLUPPERCASE123", "NoDigitsHere!"])
def test_weak_passwords_are_refused(password):
    assert password_problem(password)


def test_user_rules(client):
    create_user("rufat", PASSWORD, "admin")
    with pytest.raises(ValueError):
        create_user("rufat", PASSWORD, "admin")  # same name twice
    with pytest.raises(ValueError):
        create_user("x", PASSWORD, "admin")  # name too short
    with pytest.raises(ValueError):
        create_user("simral", PASSWORD, "superuser")  # unknown role
    assert check_login("rufat", PASSWORD)["role"] == "admin"
    assert check_login("rufat", "Wrong-Password-1") is None
    assert check_login("nobody", PASSWORD) is None


def test_user_page_needs_login(client):
    response = client.get("/users", follow_redirects=False)
    assert (response.status_code, response.headers["location"]) == (303, "/login")


@pytest.mark.parametrize("url", ["/api/v1/scans", "/api/v1/scans/scan-x", "/api/v1/scans/scan-x/results", "/api/v1/session"])
def test_api_needs_login(client, url):
    assert client.get(url).status_code == 401


def test_health_is_the_only_public_api(client):
    assert client.get("/api/v1/health").json() == {"status": "ok"}


def test_wrong_password_then_lockout(client):
    create_user("aysun", PASSWORD, "analyst")
    token = form_token(client.get("/login").text)
    for _ in range(5):
        assert client.post("/login", data={"username": "aysun", "password": "Bad-Pass-1", "csrf": token}).status_code == 401
    blocked = client.post("/login", data={"username": "aysun", "password": PASSWORD, "csrf": token})
    assert blocked.status_code == 429


def test_login_needs_csrf_token(client):
    create_user("aysun", PASSWORD, "analyst")
    response = client.post("/login", data={"username": "aysun", "password": PASSWORD, "csrf": "forged"})
    assert response.status_code == 403


def test_viewer_cannot_start_scans(client):
    csrf = log_in(client, "guest", "viewer")
    response = client.post("/api/v1/scans", json={"rootDomain": "northstar.example"}, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 403


def test_analyst_may_scan_demo_but_not_unapproved_live_domains(client):
    csrf = log_in(client, "kenan", "analyst")
    response = client.post("/api/v1/scans", json={"rootDomain": "example.com"}, headers={"X-CSRF-Token": csrf})
    assert (response.status_code, response.json()["code"]) == (403, "OUT_OF_SCOPE")


def test_only_admin_manages_users(client):
    log_in(client, "kenan", "analyst")
    assert client.get("/users").status_code == 403


def test_admin_creates_user(client):
    csrf = log_in(client, "rufat", "admin")
    response = client.post("/users", data={"username": "simral", "password": PASSWORD, "role": "analyst", "csrf": csrf})
    assert response.status_code == 200 and "User simral created" in response.text
    assert check_login("simral", PASSWORD)["role"] == "analyst"


def test_logout_ends_the_session(client):
    csrf = log_in(client, "kenan", "analyst")
    client.post("/logout", data={"csrf": csrf})
    assert client.get("/api/v1/session").status_code == 401


def test_security_headers(client):
    headers = client.get("/login").headers
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"


def test_session_cookie_is_http_only(client):
    create_user("aysun", PASSWORD, "analyst")
    token = form_token(client.get("/login").text)
    response = client.post("/login", data={"username": "aysun", "password": PASSWORD, "csrf": token}, follow_redirects=False)
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie


def test_scan_rate_limit(client):
    csrf = log_in(client, "kenan", "analyst")
    for _ in range(10):
        client.post("/api/v1/scans", json={"rootDomain": "zirvon.test"}, headers={"X-CSRF-Token": csrf})
    response = client.post("/api/v1/scans", json={"rootDomain": "zirvon.test"}, headers={"X-CSRF-Token": csrf})
    assert (response.status_code, response.json()["code"]) == (429, "RATE_LIMITED")


def test_rate_limiter_counts_per_key():
    limiter = RateLimiter(max_events=2, window_seconds=60)
    limiter.add("a")
    limiter.add("a")
    assert limiter.is_blocked("a") and not limiter.is_blocked("b")
