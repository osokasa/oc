"""Test setup. pytest runs this file before any test.

- Tests use a temporary database, never omicron.db.
- All API keys are emptied, so a test can never call a real API with your keys
  (load_dotenv does not overwrite variables that already exist).
"""
import os
import re
import tempfile

import pytest

os.environ["DATABASE_FILE"] = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["SESSION_SECRET"] = "test-secret-only-for-tests"
os.environ["SCOPE_ALLOWLIST"] = ""
os.environ["SUBFINDER_PATH"] = ""
for key_name in ["SHODAN_API_KEY", "CERTSPOTTER_API_KEY", "OTX_API_KEY", "VIRUSTOTAL_API_KEY", "NVD_API_KEY",
                 "ABUSEIPDB_API_KEY", "GROQ_API_KEY", "CENSYS_API_TOKEN", "NETLAS_API_KEY", "URLHAUS_AUTH_KEY",
                 "PULSEDIVE_API_KEY"]:
    os.environ[key_name] = ""

PASSWORD = "Test-Password-123"


@pytest.fixture
def client(tmp_path, monkeypatch):
    """A test client with its own empty database. Not logged in."""
    from fastapi.testclient import TestClient

    from app import config
    from app.core import database
    from app.main import app
    from app.security.rate_limit import failed_logins, registrations, started_scans

    monkeypatch.setattr(config, "DATABASE_FILE", str(tmp_path / "test.db"))
    database.create_tables()
    failed_logins.events.clear()
    started_scans.events.clear()
    registrations.events.clear()
    return TestClient(app)


def form_token(html):
    """The CSRF token from a page's form."""
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def log_in(client, username, role):
    """Create a user with this role, log in, and return the CSRF token for forms."""
    from app.security.users import create_user

    create_user(username, PASSWORD, role)
    token = form_token(client.get("/login").text)
    response = client.post("/login", data={"username": username, "password": PASSWORD, "csrf": token},
                           follow_redirects=False)
    assert response.status_code == 303
    return client.get("/api/v1/session").json()["csrfToken"]


def log_in_admin(client, username="rufat"):
    """An admin who also typed the password again for the admin panel. Returns the CSRF token."""
    csrf = log_in(client, username, "admin")
    response = client.post("/api/v1/admin/unlock", json={"password": PASSWORD}, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200, response.text
    return csrf


def start_demo_scan(client, csrf, domain="northstar.example"):
    """Start a scan through the API and return its id. The test client waits for the background scan."""
    response = client.post("/api/v1/scans", json={"rootDomain": domain}, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 202, response.text[:300]
    return response.json()["id"]
