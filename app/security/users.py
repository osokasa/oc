"""User accounts. Three roles, checked on the server for every request:

admin    - everything, may scan any domain, manages users
analyst  - starts scans (demo domains + domains in SCOPE_ALLOWLIST), asks the AI
viewer   - only reads results
"""
import re

from app.core.database import run_sql
from app.core.time_utils import now_utc, to_iso
from app.security.passwords import hash_password, password_problem, verify_password

ROLES = ("admin", "analyst", "viewer")
USERNAME_PATTERN = re.compile(r"[a-z0-9_.-]{3,32}")

# Checked when the username does not exist, so a wrong name and a wrong password
# take the same time (an attacker cannot learn which usernames exist).
DUMMY_HASH = hash_password("not-a-real-password-1A")


def create_user(username, password, role):
    """Create an account. Raises ValueError with a readable reason."""
    username = username.strip().lower()
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Username: 3-32 characters, letters, digits, dot, dash or underscore.")
    if role not in ROLES:
        raise ValueError(f"Role must be one of: {', '.join(ROLES)}.")
    problem = password_problem(password)
    if problem:
        raise ValueError(problem)
    if find_user(username):
        raise ValueError("This username already exists.")
    run_sql(
        "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
        (username, hash_password(password), role, to_iso(now_utc())),
    )


def find_user(username):
    """The user row (name, password hash, role), or None."""
    rows = run_sql("SELECT username, password_hash, role FROM users WHERE username = ?", (username.strip().lower(),))
    if not rows:
        return None
    return dict(rows[0])


def check_login(username, password):
    """Return the user if the username and password are right, otherwise None."""
    user = find_user(username)
    stored = user["password_hash"] if user else DUMMY_HASH
    if verify_password(password, stored) and user:
        return {"username": user["username"], "role": user["role"]}
    return None


def list_users():
    """All users without their password hashes."""
    return [dict(row) for row in run_sql("SELECT username, role, created_at FROM users ORDER BY username")]
