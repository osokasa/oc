"""All settings in one place. Values come from the .env file (see .env.example).

API keys are read only here (get_api_key), so no other file needs to know
where secrets live. Nothing secret is ever written in the code.
"""
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

PROJECT_FOLDER = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_FOLDER / ".env")

# SQLite file where users and scans are saved.
DATABASE_FILE = os.getenv("DATABASE_FILE", str(PROJECT_FOLDER / "omicron.db"))

# Folder with the demo data files (northstar.example, lumorabank.test ...).
DEMO_FOLDER = PROJECT_FOLDER / "demo_data"

# Signs the login cookie. If it is missing, a random one is made at start
# (then everybody has to log in again after a restart).
SESSION_SECRET = os.getenv("SESSION_SECRET", "").strip() or secrets.token_hex(32)

# Domains that users with the "analyst" role may scan with the real APIs.
# "*" means any domain. Admins may scan any domain; demo domains are always allowed.
SCOPE_ALLOWLIST = [item.strip().lower() for item in os.getenv("SCOPE_ALLOWLIST", "").split(",") if item.strip()]

# Self-registration (POST /api/v1/auth/register). New accounts are always "pending":
# they cannot log in until an admin approves them and picks their role. "0" turns it off.
ALLOW_REGISTRATION = os.getenv("ALLOW_REGISTRATION", "1").strip() != "0"

# Version of the terms of use (frontend/src/lib/terms.ts). New accounts must accept it; when it
# changes, every user is asked again at the next login.
TERMS_VERSION = "2026-12-06"

# Activity log (app/security/audit.py): entries older than this many days are deleted.
AUDIT_RETENTION_DAYS = int(os.getenv("AUDIT_RETENTION_DAYS", "90"))

# Admin pages need the password again ("sudo mode"); the unlock lasts this many minutes.
ADMIN_UNLOCK_MINUTES = int(os.getenv("ADMIN_UNLOCK_MINUTES", "15"))

# Set by run.py when the site runs on HTTPS: then the login cookie is sent over HTTPS only.
HTTPS_ONLY = os.getenv("OMICRON_HTTPS") == "1"

# How many seconds we wait for one provider before giving up.
REQUEST_TIMEOUT = 20


def get_api_key(name):
    """Return the API key called `name` from .env, or None if it is empty."""
    value = os.getenv(name, "").strip()
    if value == "":
        return None
    return value
