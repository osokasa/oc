"""Builds the web application: dashboard pages, JSON API and security middleware.

Start it with:  python run.py
"""
import logging
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app import config
from app.api.admin_api import router as admin_api_router
from app.api.auth_api import router as auth_api_router
from app.api.routes import router as api_router
from app.core import database
from app.security.headers import add_security_headers
from app.security import audit
from app.security.sessions import AdminLocked, LoginRequired, PermissionDenied
from app.web.auth_pages import router as auth_router
from app.web.render import page
from app.web.scan_pages import router as scan_router

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

database.create_tables()
database.fail_unfinished_scans()
audit.prune()  # activity log entries older than AUDIT_RETENTION_DAYS

# The automatic /docs pages are turned off: the API is described in docs/API.md,
# and every endpoint except /api/v1/health needs a login anyway.
app = FastAPI(title="Omicron", docs_url=None, redoc_url=None, openapi_url=None)
app.middleware("http")(add_security_headers)
app.add_middleware(SessionMiddleware, secret_key=config.SESSION_SECRET, session_cookie="omicron_session",
                   max_age=8 * 3600, same_site="lax", https_only=config.HTTPS_ONLY)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "web" / "static"), name="static")

# The React dashboard, once built (cd frontend && npm run build), is served by this same server under /app,
# so in production everything goes through one HTTPS address. Only files: every piece of data still
# comes from /api/v1, which needs a login.
FRONTEND_BUILD = Path(__file__).resolve().parent.parent / "frontend" / "dist"
if (FRONTEND_BUILD / "index.html").exists():
    @app.get("/app", include_in_schema=False)
    def frontend_root():
        """/app -> /app/ so the relative asset paths of the build work."""
        return RedirectResponse("/app/", status_code=307)

    app.mount("/app", StaticFiles(directory=FRONTEND_BUILD, html=True), name="frontend")
app.include_router(api_router)
app.include_router(auth_api_router)
app.include_router(admin_api_router)
app.include_router(auth_router)
app.include_router(scan_router)


def is_api(request: Request):
    """True for JSON API addresses (/api/...), which get JSON errors instead of pages."""
    return request.url.path.startswith("/api/")


@app.exception_handler(LoginRequired)
def login_required(request: Request, exc: LoginRequired):
    """Not logged in: the API answers 401, a page sends the browser to /login."""
    if is_api(request):
        return JSONResponse(status_code=401, content={"code": "LOGIN_REQUIRED", "message": "Log in first."})
    return RedirectResponse("/login", status_code=303)


@app.exception_handler(PermissionDenied)
def permission_denied(request: Request, exc: PermissionDenied):
    """Wrong role or missing CSRF token: 403."""
    if is_api(request):
        return JSONResponse(status_code=403, content={"code": "FORBIDDEN", "message": "Your role may not do this, or the CSRF token is missing."})
    return page(request, "message.html", {"title": "Not allowed",
                                          "text": "Your role may not do this, or the form expired. Go back, reload and try again."}, 403)


@app.exception_handler(AdminLocked)
def admin_locked(request: Request, exc: AdminLocked):
    """Admin panel without a recent password re-entry: 403 ADMIN_LOCKED."""
    return JSONResponse(status_code=403, content={"code": "ADMIN_LOCKED", "message": "Type your password again to open the admin panel."})


@app.exception_handler(RequestValidationError)
def bad_input(request: Request, exc: RequestValidationError):
    """A missing or too long field: 400 with our normal error shape."""
    if is_api(request):
        return JSONResponse(status_code=400, content={"code": "INVALID_REQUEST", "message": "The request is missing fields or a field is too long."})
    return page(request, "message.html", {"title": "Invalid input", "text": "A field was missing or too long."}, 400)
