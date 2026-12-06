"""Admin panel: every scan with a short summary, and deleting scans (docs/API.md).

GET  /api/v1/admin/scans            admin: all scans (newest first, at most 500) + totals
DELETE /api/v1/admin/scans/{id}     admin: delete one finished scan
POST /api/v1/admin/scans/delete     admin: {ids: [...]} delete several at once

A running scan cannot be deleted (its background task would write it back).
Every POST / DELETE needs the header X-CSRF-Token.
"""
import logging
from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.core import database
from app.core.decision import DECISION_THRESHOLD
from app.core.time_utils import now_utc, parse_time
from app.security.sessions import check_csrf, require_role

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/admin")
admin_only = require_role("admin")
FAILED_SOURCE = ("FAILED", "TIMEOUT", "RATE_LIMITED")


class DeleteBody(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=100)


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


def delete_many(ids, admin):
    """Delete each id; report what was deleted and why the others were not."""
    outcome = {"deleted": [], "running": [], "missing": []}
    for scan_id in dict.fromkeys(ids):  # the same id twice counts once
        outcome[database.delete_scan(scan_id)].append(scan_id)
    deleted = outcome["deleted"]
    if deleted:
        logger.info("Admin %s deleted %d scan(s): %s", admin["username"], len(deleted), ", ".join(deleted))
    return outcome


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: str, request: Request, admin=Depends(admin_only)):
    check_csrf(request, request.headers.get("X-CSRF-Token"))
    result = delete_many([scan_id], admin)
    if result["running"]:
        return error(409, "SCAN_RUNNING", "This scan is still running. Delete it when it has finished.")
    if result["missing"]:
        return error(404, "NOT_FOUND", "Scan not found.")
    return {"status": "deleted"}


@router.post("/scans/delete")
def delete_scans(request: Request, body: DeleteBody, admin=Depends(admin_only)):
    check_csrf(request, request.headers.get("X-CSRF-Token"))
    return delete_many(body.ids, admin)
