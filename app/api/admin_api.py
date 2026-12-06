"""Admin panel (docs/API.md).

POST /api/v1/admin/unlock           admin: {password}: opens the panel for ADMIN_UNLOCK_MINUTES
POST /api/v1/admin/lock             admin: closes it now
GET  /api/v1/admin/scans            admin*: all scans (newest first, at most 500) + totals
DELETE /api/v1/admin/scans/{id}     admin*: delete one finished scan
POST /api/v1/admin/scans/delete     admin*: {ids: [...]} delete several at once
GET  /api/v1/admin/audit            admin*: activity log; ?reason= is required (why are you reading it?)

admin* = admin role AND unlocked (the password typed again recently), otherwise 403 ADMIN_LOCKED.
A running scan cannot be deleted (its background task would write it back).
Every POST / DELETE needs the header X-CSRF-Token.
"""
import logging
from datetime import timedelta

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import config
from app.core import database
from app.core.decision import DECISION_THRESHOLD
from app.core.time_utils import now_utc, parse_time
from app.security import audit, users
from app.security.rate_limit import failed_logins
from app.security.sessions import check_csrf, lock_admin, require_role, require_unlocked_admin, unlock_admin

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/admin")
admin_role = require_role("admin")
admin_only = require_unlocked_admin
FAILED_SOURCE = ("FAILED", "TIMEOUT", "RATE_LIMITED")


class DeleteBody(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=100)


class UnlockBody(BaseModel):
    password: str = Field(max_length=256)


def error(status_code, code, message):
    return JSONResponse(status_code=status_code, content={"code": code, "message": message})


def summary(job, results, has_ai):
    """One table row: the job plus counts from its results (zeros while the scan runs)."""
    started, finished = parse_time(job.get("createdAt")), parse_time(job.get("completedAt"))
    findings = results["findings"] if results else []
    worst = max(findings, key=lambda f: f["riskScore"], default=None)
    return {
        "id": job["id"],
        "rootDomain": job["rootDomain"],
        "aliases": job.get("aliases", []),
        "status": job["status"],
        "dataOrigin": job["dataOrigin"],
        "startedBy": job["startedBy"],
        "createdAt": job["createdAt"],
        "completedAt": job.get("completedAt"),
        "durationSeconds": int((finished - started).total_seconds()) if started and finished else None,
        "error": job.get("error"),
        "sourceProblems": sum(1 for run in job.get("sourceRuns", []) if run.get("status") in FAILED_SOURCE),
        "assets": len(results["assets"]) if results else 0,
        "services": len(results["services"]) if results else 0,
        "lookalikes": len(results["lookalikes"]) if results else 0,
        "findings": len(findings),
        "decisions": sum(1 for f in findings if f["riskScore"] >= DECISION_THRESHOLD),
        "maxRisk": worst["riskScore"] if worst else None,
        "maxSeverity": worst["severity"] if worst else None,
        "hasAiSummary": has_ai,
    }


@router.post("/unlock")
def unlock(request: Request, body: UnlockBody, admin=Depends(admin_role)):
    """Type the password again to open the admin panel. Wrong passwords count toward the login lockout."""
    check_csrf(request, request.headers.get("X-CSRF-Token"))
    limit_key = f"{admin['username']}|{audit.client_address(request) or 'unknown address'}"
    if failed_logins.is_blocked(limit_key):
        return error(429, "RATE_LIMITED", "Too many wrong passwords. Wait 10 minutes.")
    if users.check_login(admin["username"], body.password) is None:
        failed_logins.add(limit_key)
        audit.record(request, "ADMIN_UNLOCK", outcome="failed")
        return error(401, "BAD_PASSWORD", "Wrong password.")
    failed_logins.reset(limit_key)
    until = unlock_admin(request)
    audit.record(request, "ADMIN_UNLOCK", detail=f"{config.ADMIN_UNLOCK_MINUTES} min")
    return {"adminUnlockedUntil": until}


@router.post("/lock")
def lock(request: Request, admin=Depends(admin_role)):
    check_csrf(request, request.headers.get("X-CSRF-Token"))
    lock_admin(request)
    return {"adminUnlockedUntil": None}


@router.get("/audit")
def read_audit(request: Request, admin=Depends(admin_only), reason: str = Query(default="", max_length=40),
               note: str = Query(default="", max_length=200), user: str | None = Query(default=None, max_length=64),
               action: str = Query(default="", max_length=40), q: str = Query(default="", max_length=100),
               limit: int = Query(default=300, ge=1, le=1000)):
    """The activity log. Reading it needs a reason; the reading itself is logged (once per reason
    in 10 minutes, so changing a filter does not add an entry each time)."""
    if reason not in audit.READ_REASONS:
        return error(400, "REASON_REQUIRED", "Say why you open the activity log.")
    if not audit.viewed_recently(admin["username"], reason):
        audit.record(request, "AUDIT_VIEWED", detail=f"{reason} {note}".strip())
    audit.prune()
    return {
        "entries": audit.entries(username=user or None, action=action or None, query=q.strip(), limit=limit),
        "users": audit.distinct("username"),
        "actions": audit.distinct("action"),
        "retentionDays": config.AUDIT_RETENTION_DAYS,
    }


@router.get("/scans")
def list_scans(admin=Depends(admin_only)):
    """All scans with a summary, and totals for the KPI cards."""
    rows = [summary(*row) for row in database.all_scans()]
    week_ago = now_utc() - timedelta(days=7)
    statuses = [row["status"] for row in rows]
    stats = {
        "total": len(rows),
        "completed": statuses.count("COMPLETED"),
        "partial": statuses.count("PARTIAL"),
        "failed": statuses.count("FAILED"),
        "running": statuses.count("RUNNING"),
        "domains": len({row["rootDomain"] for row in rows}),
        "users": len({row["startedBy"] for row in rows}),
        "lastWeek": sum(1 for row in rows if (parse_time(row["createdAt"]) or week_ago) > week_ago),
    }
    return {"scans": rows, "stats": stats}


def delete_many(request, ids, admin):
    """Delete each id; report what was deleted and why the others were not."""
    outcome = {"deleted": [], "running": [], "missing": []}
    for scan_id in dict.fromkeys(ids):  # the same id twice counts once
        job = database.get_job(scan_id)
        result = database.delete_scan(scan_id)
        outcome[result].append(scan_id)
        if result == "deleted":
            audit.record(request, "SCAN_DELETED", target=job["rootDomain"], detail=f"{scan_id} by {job['startedBy']}")
    deleted = outcome["deleted"]
    if deleted:
        logger.info("Admin %s deleted %d scan(s): %s", admin["username"], len(deleted), ", ".join(deleted))
    return outcome


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: str, request: Request, admin=Depends(admin_only)):
    check_csrf(request, request.headers.get("X-CSRF-Token"))
    result = delete_many(request, [scan_id], admin)
    if result["running"]:
        return error(409, "SCAN_RUNNING", "This scan is still running. Delete it when it has finished.")
    if result["missing"]:
        return error(404, "NOT_FOUND", "Scan not found.")
    return {"status": "deleted"}


@router.post("/scans/delete")
def delete_scans(request: Request, body: DeleteBody, admin=Depends(admin_only)):
    check_csrf(request, request.headers.get("X-CSRF-Token"))
    return delete_many(request, body.ids, admin)
