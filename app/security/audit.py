"""Activity log: who did what, when and from which address.

Why we keep it (also told to every user in the terms of use, frontend/src/lib/terms.ts):
- account security: notice a stolen account (logins from a new address, many failed logins)
- abuse: scans of domains nobody approved (refused scans are logged too)
- incidents: find out what happened and who changed what (admin actions)

What is never written: passwords, API keys, and the name typed in a failed login
(people sometimes type their password into the name field).

Who reads it: only admins, only with a stated reason (READ_REASONS), and every reading is
itself logged. Each user can see their own entries. Entries older than
AUDIT_RETENTION_DAYS (default 90) are deleted.
"""
import logging
import sqlite3
from datetime import timedelta

from app import config
from app.core.database import run_sql
from app.core.time_utils import now_utc, to_iso

logger = logging.getLogger(__name__)

READ_REASONS = {
    "SECURITY_INCIDENT": "security incident",
    "ABUSE_SUSPECTED": "suspected abuse",
    "USER_REQUEST": "the user asked for it",
    "LEGAL_REQUEST": "legal request",
    "SECURITY_REVIEW": "periodic security review",
}
LIMITS = {"target": 200, "detail": 300}


def client_address(request):
    """The caller's IP address (as seen by the server)."""
    return request.client.host if request is not None and request.client else ""


def record(request, action, username=None, target="", detail="", outcome="ok"):
    """Write one entry. `username` defaults to the logged-in user. Never raises:
    a broken log must not break the action itself (the error goes to the server log)."""
    if username is None and request is not None:
        username = request.session.get("username", "")
    try:
        run_sql(
            "INSERT INTO audit_log (at, username, action, target, detail, ip, outcome) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (to_iso(now_utc()), username or "", action, str(target)[:LIMITS["target"]],
             " ".join(str(detail).split())[:LIMITS["detail"]], client_address(request), outcome),
        )
    except sqlite3.Error:
        logger.exception("Could not write the activity log entry %s", action)


def entries(username=None, action=None, query="", limit=500):
    """Newest first. Filters: exact user, exact action, text in target / detail / address."""
    sql = "SELECT id, at, username, action, target, detail, ip, outcome FROM audit_log WHERE 1 = 1"
    values = []
    if username is not None:
        sql += " AND username = ?"
        values.append(username)
    if action:
        sql += " AND action = ?"
        values.append(action)
    if query:
        sql += " AND (target LIKE ? OR detail LIKE ? OR ip LIKE ?)"
        values += [f"%{query}%"] * 3
    sql += " ORDER BY id DESC LIMIT ?"
    values.append(limit)
    return [dict(row) for row in run_sql(sql, values)]


DISTINCT_QUERIES = {
    "username": "SELECT DISTINCT username FROM audit_log WHERE username != '' ORDER BY 1",
    "action": "SELECT DISTINCT action FROM audit_log ORDER BY 1",
}


def distinct(column):
    """All values of one column, for the filter lists ("username" or "action")."""
    return [row[0] for row in run_sql(DISTINCT_QUERIES[column])]


def viewed_recently(admin, reason, minutes=10):
    """True if this admin already logged a reading with this reason in the last minutes
    (so changing a filter does not write a new entry each time)."""
    since = to_iso(now_utc() - timedelta(minutes=minutes))
    rows = run_sql("SELECT 1 FROM audit_log WHERE username = ? AND action = 'AUDIT_VIEWED' AND at >= ? AND detail LIKE ?",
                   (admin, since, f"{reason}%"))
    return bool(rows)


def prune(days=None):
    """Delete entries older than the retention time. Returns how many were deleted."""
    days = config.AUDIT_RETENTION_DAYS if days is None else days
    cutoff = to_iso(now_utc() - timedelta(days=days))
    old = run_sql("SELECT COUNT(*) AS n FROM audit_log WHERE at < ?", (cutoff,))[0]["n"]
    if old:
        run_sql("DELETE FROM audit_log WHERE at < ?", (cutoff,))
    return old
