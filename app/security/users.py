"""User accounts. Three roles, checked on the server for every request:

admin    - everything, may scan any domain, manages users
analyst  - starts scans (demo domains + domains in SCOPE_ALLOWLIST), asks the AI
viewer   - only reads results

Two states:
active   - may log in
pending  - registered by themselves (POST /api/v1/auth/register), waits for an admin.
           A pending account cannot log in and sees nothing until an admin approves it
           and picks its role, because every user can read every scan.
"""
import re

from app.core.database import run_sql
from app.core.time_utils import now_utc, to_iso
from app.security.passwords import hash_password, password_problem, verify_password

ROLES = ("admin", "analyst", "viewer")
STATUSES = ("active", "pending")
USERNAME_PATTERN = re.compile(r"[a-z0-9_.-]{3,32}")
NOTE_MAX_LENGTH = 200
MAX_PENDING = 50  # more waiting requests than this = someone is spamming the form

# Checked when the username does not exist, so a wrong name and a wrong password
# take the same time (an attacker cannot learn which usernames exist).
DUMMY_HASH = hash_password("not-a-real-password-1A")


def create_user(username, password, role, status="active", note=""):
    """Create an account. Raises ValueError with a readable reason."""
    username = username.strip().lower()
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Username: 3-32 characters, letters, digits, dot, dash or underscore.")
    if role not in ROLES:
        raise ValueError(f"Role must be one of: {', '.join(ROLES)}.")
    if status not in STATUSES:
        raise ValueError("Unknown account status.")
    problem = password_problem(password)
    if problem:
        raise ValueError(problem)
    if find_user(username):
        raise ValueError("This username already exists.")
    note = " ".join(str(note).split())[:NOTE_MAX_LENGTH]  # one line, no control characters
    run_sql(
        "INSERT INTO users (username, password_hash, role, created_at, status, note) VALUES (?, ?, ?, ?, ?, ?)",
        (username, hash_password(password), role, to_iso(now_utc()), status, note),
    )


def register_user(username, password, note, terms_version):
    """Self-registration: a pending viewer account that an admin must approve.
    The caller has checked that the user accepted this version of the terms of use."""
    if count_users("pending") >= MAX_PENDING:
        raise ValueError("Too many requests are waiting for an admin. Try again later.")
    create_user(username, password, "viewer", status="pending", note=note)
    accept_terms(username, terms_version)


def accept_terms(username, version):
    """Remember which version of the terms of use the user accepted, and when."""
    run_sql("UPDATE users SET terms_version = ?, terms_accepted_at = ? WHERE username = ?",
            (version, to_iso(now_utc()), username.strip().lower()))


def find_user(username):
    """The user row (name, password hash, role, status, accepted terms version), or None."""
    rows = run_sql("SELECT username, password_hash, role, status, terms_version FROM users WHERE username = ?",
                   (username.strip().lower(),))
    if not rows:
        return None
    return dict(rows[0])


def check_login(username, password):
    """Return the user (with its status) if the username and password are right, otherwise None.
    The caller decides what a pending account may do."""
    user = find_user(username)
    stored = user["password_hash"] if user else DUMMY_HASH
    if verify_password(password, stored) and user:
        return {"username": user["username"], "role": user["role"], "status": user["status"]}
    return None


def list_users():
    """All users without their password hashes; pending requests first."""
    return [dict(row) for row in run_sql(
        "SELECT username, role, status, note, created_at, terms_version, terms_accepted_at FROM users "
        "ORDER BY status = 'pending' DESC, username")]


def count_users(status, role=None):
    """How many accounts have this status (and role)."""
    if role:
        rows = run_sql("SELECT COUNT(*) AS n FROM users WHERE status = ? AND role = ?", (status, role))
    else:
        rows = run_sql("SELECT COUNT(*) AS n FROM users WHERE status = ?", (status,))
    return rows[0]["n"]


def existing(username):
    """The user, or LookupError."""
    user = find_user(username)
    if user is None:
        raise LookupError("No such user.")
    return user


def approve_user(username, role):
    """A pending account becomes active with the role the admin picked."""
    if role not in ROLES:
        raise ValueError(f"Role must be one of: {', '.join(ROLES)}.")
    user = existing(username)
    if user["status"] != "pending":
        raise ValueError("This account is not waiting for approval.")
    run_sql("UPDATE users SET status = 'active', role = ? WHERE username = ?", (role, user["username"]))


def set_role(username, role, acting_admin):
    """Change the role of an active account. The last admin cannot lose the admin role."""
    if role not in ROLES:
        raise ValueError(f"Role must be one of: {', '.join(ROLES)}.")
    user = existing(username)
    if user["status"] != "active":
        raise ValueError("Approve the account first.")
    if user["role"] == "admin" and role != "admin" and count_users("active", "admin") <= 1:
        raise ValueError("There must be at least one admin.")
    if user["username"] == acting_admin and role != "admin":
        raise ValueError("You cannot remove your own admin role.")
    run_sql("UPDATE users SET role = ? WHERE username = ?", (role, user["username"]))


def delete_user(username, acting_admin):
    """Remove an account (also used to reject a pending request). Never yourself, never the last admin."""
    user = existing(username)
    if user["username"] == acting_admin:
        raise ValueError("You cannot delete your own account.")
    if user["status"] == "active" and user["role"] == "admin" and count_users("active", "admin") <= 1:
        raise ValueError("There must be at least one admin.")
    run_sql("DELETE FROM users WHERE username = ?", (user["username"],))
