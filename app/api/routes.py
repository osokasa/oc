"""JSON API (docs/API.md). Every endpoint except /health needs a logged-in session.

GET  /api/v1/health                   public: is the server up?
GET  /api/v1/session                  who am I, and my CSRF token for POST requests
POST /api/v1/scans                    start a scan (analyst, admin)
GET  /api/v1/scans                    recent scans
GET  /api/v1/scans/{id}               scan status: RUNNING, COMPLETED, PARTIAL or FAILED
GET  /api/v1/scans/{id}/results       everything the dashboard shows, plus the decision layer
GET  /api/v1/scans/{id}/findings/{fid}/evidence-pack   one finding, sealed with SHA-256 (download)
POST /api/v1/scans/{id}/ai-summary    AI action plan (analyst, admin)
POST requests must send the header X-CSRF-Token.
"""
import re

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.ai.assistant import AssistantError, summarize_scan
from app.core import database
from app.core.decision import decision_view, evidence_pack
from app.core.scan_requests import ScanRequestError, start_scan
from app.security import audit
from app.security.sessions import check_csrf, csrf_token, require_role, require_user, session_info as describe_session

router = APIRouter(prefix="/api/v1")
can_write = require_role("admin", "analyst")


class ScanRequest(BaseModel):
    """The JSON body of POST /scans. Field lengths are limited."""

    rootDomain: str = Field(max_length=253)
    aliases: str = Field(default="", max_length=600)
    mode: str = "PASSIVE"


class AiRequest(BaseModel):
    """The JSON body of POST /ai-summary: the answer language."""

    language: str = Field(default="en", pattern="^(en|az)$")


def error(status_code, code, message):
    """Every error has the same shape: {"code": "...", "message": "..."}."""
    return JSONResponse(status_code=status_code, content={"code": code, "message": message})


@router.get("/health")
def health():
    """Public check that the server is up."""
    return {"status": "ok"}


@router.get("/session")
def session_info(request: Request, user=Depends(require_user)):
    """Who is logged in, the CSRF token for POST requests, whether the terms are accepted,
    and for admins: waiting registrations and how long the admin panel stays unlocked."""
    return {**describe_session(request, user), "csrfToken": csrf_token(request)}


@router.post("/scans", status_code=202)
def create_scan(request: Request, body: ScanRequest, background_tasks: BackgroundTasks, user=Depends(can_write)):
    """Start a scan (analyst or admin, CSRF token required)."""
    check_csrf(request, request.headers.get("X-CSRF-Token"))
    if body.mode != "PASSIVE":
        return error(400, "ACTIVE_SCAN_DISABLED", "Only passive scans are allowed.")
    try:
        return start_scan(user, body.rootDomain, body.aliases, background_tasks, request)
    except ScanRequestError as problem:
        return error(problem.status_code, problem.code, problem.message)


@router.get("/scans")
def list_scans(user=Depends(require_user), mine: bool = False, limit: int = Query(default=20, ge=1, le=100)):
    """The most recent scans. mine=true: only the scans this user started (the history in the menu)."""
    return database.recent_jobs(limit, started_by=user["username"] if mine else None)


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, user=Depends(require_user)):
    """Status of one scan."""
    job = database.get_job(scan_id)
    if job is None:
        return error(404, "NOT_FOUND", "Scan not found.")
    return job


@router.get("/scans/{scan_id}/results")
def get_results(scan_id: str, user=Depends(require_user)):
    """All results of one finished scan, with the decision layer (docs/DECISION_MODEL.md)."""
    results = database.get_results(scan_id)
    if results is None:
        return error(404, "NOT_FOUND", "This scan has no results yet.")
    results["decision"] = decision_view(results)
    return results


@router.get("/scans/{scan_id}/findings/{finding_id}/evidence-pack")
def get_evidence_pack(request: Request, scan_id: str, finding_id: str, user=Depends(require_user)):
    """One finding with its evidence and a SHA-256 seal, as a file for a takedown request."""
    results = database.get_results(scan_id)
    pack = evidence_pack(results, finding_id) if results else None
    if pack is None:
        return error(404, "NOT_FOUND", "Finding not found.")
    name = re.sub(r"[^a-z0-9.-]+", "-", pack["finding"]["target"].lower()).strip("-")[:60] or "finding"
    audit.record(request, "EVIDENCE_PACK", target=pack["finding"]["target"], detail=scan_id)
    return JSONResponse(pack, headers={"Content-Disposition": f'attachment; filename="omicron-evidence-{name}.json"'})


@router.post("/scans/{scan_id}/ai-summary")
def ai_summary(scan_id: str, request: Request, body: AiRequest, user=Depends(can_write)):
    """Ask the AI for an action plan and save it with the scan."""
    check_csrf(request, request.headers.get("X-CSRF-Token"))
    results = database.get_results(scan_id)
    if results is None:
        return error(404, "NOT_FOUND", "This scan has no results yet.")
    try:
        summary = summarize_scan(results, body.language)
    except AssistantError as problem:
        return error(503 if problem.code == "AI_NOT_CONFIGURED" else 502, problem.code, problem.message)
    database.save_ai_summary(scan_id, summary)
    audit.record(request, "AI_SUMMARY", target=results["scan"]["rootDomain"], detail=scan_id)
    return summary
