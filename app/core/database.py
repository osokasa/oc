"""Saves users and scans in a SQLite file (omicron.db).

One row per scan. The scan job and its results are stored as JSON text,
because the dashboard always reads them as a whole.
Every SQL statement uses "?" placeholders, never string formatting, so input
can never change the SQL (no SQL injection).
"""
import json
import sqlite3

from app import config


def run_sql(sql, values=()):
    """Run one SQL statement and return all rows. Opens and closes its own connection."""
    connection = sqlite3.connect(config.DATABASE_FILE)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(sql, values).fetchall()
        connection.commit()
        return rows
    finally:
        connection.close()


# Columns added to the users table after the first version (whole statements: no SQL is built from strings).
USER_COLUMN_UPGRADES = {
    "status": "ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'",
    "note": "ALTER TABLE users ADD COLUMN note TEXT NOT NULL DEFAULT ''",
    "terms_version": "ALTER TABLE users ADD COLUMN terms_version TEXT NOT NULL DEFAULT ''",
    "terms_accepted_at": "ALTER TABLE users ADD COLUMN terms_accepted_at TEXT NOT NULL DEFAULT ''",
}


def create_tables():
    """Create the users and scans tables if they do not exist yet."""
    run_sql("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
            created_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            note TEXT NOT NULL DEFAULT '',
            terms_version TEXT NOT NULL DEFAULT '',
            terms_accepted_at TEXT NOT NULL DEFAULT ''
        )
    """)
    # Older databases were made before self-registration: add the two columns.
    # Existing accounts become 'active', so nobody is locked out by the upgrade.
    # Accounts made before the terms of use existed have no accepted version: they are asked at login.
    columns = {row["name"] for row in run_sql("PRAGMA table_info(users)")}
    for name, statement in USER_COLUMN_UPGRADES.items():
        if name not in columns:
            run_sql(statement)
    run_sql("""
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            root_domain TEXT NOT NULL,
            data_origin TEXT NOT NULL,
            status TEXT NOT NULL,
            started_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            job_json TEXT NOT NULL,
            results_json TEXT,
            ai_json TEXT
        )
    """)
    # Activity log: who did what, when, from where (app/security/audit.py). Never passwords.
    run_sql("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            at TEXT NOT NULL,
            username TEXT NOT NULL DEFAULT '',
            action TEXT NOT NULL,
            target TEXT NOT NULL DEFAULT '',
            detail TEXT NOT NULL DEFAULT '',
            ip TEXT NOT NULL DEFAULT '',
            outcome TEXT NOT NULL DEFAULT 'ok'
        )
    """)
    run_sql("CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log (at)")
    run_sql("CREATE INDEX IF NOT EXISTS scans_started_by ON scans (started_by, created_at)")


def save_job(job):
    """Insert a new scan, or update it if it already exists."""
    run_sql(
        """
        INSERT INTO scans (id, root_domain, data_origin, status, started_by, created_at, job_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET status = excluded.status, job_json = excluded.job_json
        """,
        (job["id"], job["rootDomain"], job["dataOrigin"], job["status"], job["startedBy"], job["createdAt"], json.dumps(job)),
    )


def save_results(job, results):
    """Store the finished job and its results."""
    run_sql(
        "UPDATE scans SET status = ?, job_json = ?, results_json = ? WHERE id = ?",
        (job["status"], json.dumps(job), json.dumps(results), job["id"]),
    )


def save_ai_summary(scan_id, summary):
    """Store the AI plan next to the scan."""
    run_sql("UPDATE scans SET ai_json = ? WHERE id = ?", (json.dumps(summary), scan_id))


def get_job(scan_id):
    """The scan job (status, sources ...), or None."""
    rows = run_sql("SELECT job_json FROM scans WHERE id = ?", (scan_id,))
    return json.loads(rows[0]["job_json"]) if rows else None


def get_results(scan_id):
    """The scan results, or None while the scan is running or failed."""
    rows = run_sql("SELECT results_json FROM scans WHERE id = ? AND results_json IS NOT NULL", (scan_id,))
    return json.loads(rows[0]["results_json"]) if rows else None


def get_ai_summary(scan_id):
    """The saved AI plan of a scan, or None."""
    rows = run_sql("SELECT ai_json FROM scans WHERE id = ? AND ai_json IS NOT NULL", (scan_id,))
    return json.loads(rows[0]["ai_json"]) if rows else None


def recent_jobs(limit=20, started_by=None):
    """The newest scans first; only one user's scans if started_by is given (their history)."""
    if started_by:
        rows = run_sql("SELECT job_json FROM scans WHERE started_by = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
                       (started_by, limit))
    else:
        rows = run_sql("SELECT job_json FROM scans ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,))
    return [json.loads(row["job_json"]) for row in rows]


def get_previous_results(root_domain, data_origin, current_scan_id):
    """Results of the last finished scan of the same domain and data origin."""
    rows = run_sql(
        """
        SELECT results_json FROM scans
        WHERE root_domain = ? AND data_origin = ? AND id != ?
          AND status IN ('COMPLETED', 'PARTIAL') AND results_json IS NOT NULL
        ORDER BY created_at DESC, rowid DESC LIMIT 1
        """,
        (root_domain, data_origin, current_scan_id),
    )
    return json.loads(rows[0]["results_json"]) if rows else None


def count_finished_scans(root_domain, data_origin):
    """How many scans of this domain finished (the demo uses it to pick the next run)."""
    rows = run_sql(
        "SELECT COUNT(*) AS total FROM scans WHERE root_domain = ? AND data_origin = ? AND status IN ('COMPLETED', 'PARTIAL')",
        (root_domain, data_origin),
    )
    return rows[0]["total"]


def is_running(root_domain):
    """True if a scan for this domain is running now."""
    rows = run_sql("SELECT id FROM scans WHERE root_domain = ? AND status = 'RUNNING'", (root_domain,))
    return len(rows) > 0


def all_scans(limit=500):
    """Every scan for the admin page, newest first: the job and its results (None while running)."""
    rows = run_sql(
        "SELECT job_json, results_json, ai_json IS NOT NULL AS has_ai FROM scans ORDER BY created_at DESC, rowid DESC LIMIT ?",
        (limit,),
    )
    return [(json.loads(row["job_json"]), json.loads(row["results_json"]) if row["results_json"] else None,
             bool(row["has_ai"])) for row in rows]


def delete_scan(scan_id):
    """Remove a finished scan with its results and AI plan. A running scan is never deleted:
    its background task would write it back. Returns "deleted", "running" or "missing"."""
    rows = run_sql("SELECT status FROM scans WHERE id = ?", (scan_id,))
    if not rows:
        return "missing"
    if rows[0]["status"] == "RUNNING":
        return "running"
    run_sql("DELETE FROM scans WHERE id = ? AND status != 'RUNNING'", (scan_id,))
    return "deleted"


def fail_unfinished_scans():
    """If the server stopped during a scan, that scan can never finish. Mark it FAILED on start."""
    for row in run_sql("SELECT job_json FROM scans WHERE status = 'RUNNING'"):
        job = json.loads(row["job_json"])
        job["status"] = "FAILED"
        job["error"] = {"code": "SERVER_RESTARTED", "message": "The server restarted before this scan finished."}
        save_job(job)
