"""Login, logout and user management pages.

Every form sends the CSRF token, and every POST checks it (check_csrf).
"""
import logging

from fastapi import APIRouter, Depends, Form, Request

from app.security import audit, users
from app.security.login_flow import attempt_login
from app.security.sessions import check_csrf, current_user, log_out, require_role
from app.web.render import go, page

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/login")
def login_page(request: Request):
    """The login form (logged-in users go to the scan list)."""
    if current_user(request):
        return go("/")
    return page(request, "login.html", {"error": None})


@router.post("/login")
def login(request: Request, username: str = Form(max_length=64), password: str = Form(max_length=256),
          csrf: str = Form(max_length=64)):
    """Check CSRF, the lockout and the password, then start the session."""
    check_csrf(request, csrf)
    result, _ = attempt_login(request, username, password)
    if result == "blocked":
        return page(request, "login.html", {"error": "Too many wrong passwords. Wait 10 minutes."}, 429)
    if result == "bad":
        return page(request, "login.html", {"error": "Wrong username or password."}, 401)
    if result == "pending":
        return page(request, "login.html", {"error": "Your account is waiting for an admin's approval."}, 403)
    return go("/")


@router.post("/logout")
def logout(request: Request, csrf: str = Form(max_length=64)):
    """End the session."""
    check_csrf(request, csrf)
    audit.record(request, "LOGOUT")
    log_out(request)
    return go("/login")


@router.get("/users")
def users_page(request: Request, user=Depends(require_role("admin"))):
    """List of users and the form to add one (admins only)."""
    return page(request, "users.html", {"users": users.list_users(), "roles": users.ROLES, "error": None, "done": None})


@router.post("/users")
def add_user(request: Request, username: str = Form(max_length=64), password: str = Form(max_length=256),
             role: str = Form(max_length=16), csrf: str = Form(max_length=64), user=Depends(require_role("admin"))):
    """Create a user from the form (admins only)."""
    check_csrf(request, csrf)
    try:
        users.create_user(username, password, role)
    except ValueError as problem:
        context = {"users": users.list_users(), "roles": users.ROLES, "error": str(problem), "done": None}
        return page(request, "users.html", context, 400)
    logger.info("Admin %s created user %s with role %s", user["username"], username.strip().lower(), role)
    audit.record(request, "USER_CREATED", target=username.strip().lower(), detail=f"role {role}")
    context = {"users": users.list_users(), "roles": users.ROLES, "error": None, "done": f"User {username} created."}
    return page(request, "users.html", context)
