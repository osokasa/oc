"""The dashboard pages: start a scan, the 7 result views, the AI plan, downloads.

Every page needs a logged-in user (require_user); starting a scan or asking the AI
needs the analyst or admin role. Every form sends the CSRF token and every POST checks it.
"""
from fastapi import APIRouter, BackgroundTasks, Depends, Form, Request
from fastapi.responses import JSONResponse, Response

from app.ai.assistant import AssistantError, summarize_scan
from app.core import database
from app.core.scan_requests import ScanRequestError, start_scan
from app.security import audit
from app.security.sessions import check_csrf, require_role, require_user
from app.sources.demo_sources import DEMO_FILES
from app.web import view_helpers
from app.web.render import go, page

router = APIRouter()
can_write = require_role("admin", "analyst")


def home_context(**extra):
    """Values of the start page: recent scans and demo domains."""
    return {"jobs": database.recent_jobs(), "demo_domains": list(DEMO_FILES), "error": None, **extra}


@router.get("/")
def home(request: Request, user=Depends(require_user)):
    """Start page: scan form, demo buttons, recent scans."""
    return page(request, "home.html", home_context())


@router.post("/scans")
def create_scan(request: Request, background_tasks: BackgroundTasks, root_domain: str = Form(max_length=253),
                aliases: str = Form(default="", max_length=600), csrf: str = Form(max_length=64),
                user=Depends(can_write)):
    """The scan form was sent: start the scan and open its page."""
    check_csrf(request, csrf)
    try:
        job = start_scan(user, root_domain, aliases, background_tasks, request)
    except ScanRequestError as problem:
        context = home_context(error=problem.message, typed_domain=root_domain, typed_aliases=aliases)
        return page(request, "home.html", context, problem.status_code)
    return go(f"/scans/{job['id']}")


@router.get("/scans/{scan_id}")
def scan_page(request: Request, scan_id: str, user=Depends(require_user)):
    """A scan opens on its Overview."""
    return scan_view(request, scan_id, "overview", user)


@router.get("/scans/{scan_id}/{view}")
def scan_view(request: Request, scan_id: str, view: str, user=Depends(require_user)):
    """One of the 7 result pages of a scan (or the 'running' page)."""
    job = database.get_job(scan_id)
    if job is None or view not in view_helpers.VIEWS:
        return page(request, "message.html", {"title": "Not found", "text": "This scan or page does not exist."}, 404)
    if job["status"] == "RUNNING":
        return page(request, "running.html", {"job": job})
    results = database.get_results(scan_id)
    if results is None:
        return page(request, "message.html", {"title": "Scan failed", "text": job["error"]["message"]})
    query = request.query_params.get("q", "")[:100]
    context = {
        "scan": results["scan"], "results": results, "view": view, "views": view_helpers.VIEWS, "query": query,
        "counts": view_helpers.nav_counts(results), "summary": view_helpers.summarize(results),
        "ai": database.get_ai_summary(scan_id), "ai_error": request.session.pop("ai_error", None),
        "rows": view_helpers.rows_for_view(results, view, query, request.query_params.get("severity", "")),
    }
    return page(request, f"{view}.html", context)


@router.post("/scans/{scan_id}/ai")
def ask_ai(request: Request, scan_id: str, language: str = Form(pattern="^(en|az)$"),
           csrf: str = Form(max_length=64), user=Depends(can_write)):
    """The AI button was pressed: make the plan and show the Overview again."""
    check_csrf(request, csrf)
    results = database.get_results(scan_id)
    if results is None:
        return go("/")
    try:
        database.save_ai_summary(scan_id, summarize_scan(results, language))
        audit.record(request, "AI_SUMMARY", target=results["scan"]["rootDomain"], detail=scan_id)
    except AssistantError as problem:
        request.session["ai_error"] = problem.message
    return go(f"/scans/{scan_id}")


@router.get("/scans/{scan_id}/export/{file_type}")
def export(request: Request, scan_id: str, file_type: str, user=Depends(require_user)):
    """Download the results as JSON or the findings as CSV."""
    results = database.get_results(scan_id)
    if results is None or file_type not in ("json", "csv"):
        return Response("Not found", status_code=404)
    audit.record(request, "EXPORT", target=results["scan"]["rootDomain"], detail=f"{file_type} {scan_id}")
    name = f"omicron-{results['scan']['rootDomain']}-{scan_id}"
    if file_type == "json":
        return JSONResponse(results, headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
    return Response(view_helpers.findings_csv(results), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}-findings.csv"'})
