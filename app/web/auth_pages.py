"""Login, logout and user management pages.

Every form sends the CSRF token, and every POST checks it (check_csrf).
"""
import logging

from fastapi import APIRouter, Depends, Form, Request

from app.security import users
from app.security.rate_limit import failed_logins
from app.security.sessions import check_csrf, current_user, log_in, log_out, require_role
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
    address = request.client.host if request.client else "unknown address"
    limit_key = f"{username.strip().lower()}|{address}"
    if failed_logins.is_blocked(limit_key):
        return page(request, "login.html", {"error": "Too many wrong passwords. Wait 10 minutes."}, 429)
    user = users.check_login(username, password)
    if user is None:
        failed_logins.add(limit_key)
        # The typed name is not logged: people sometimes type their password into the name field.
        logger.warning("Failed login from %s", address)
        return page(request, "login.html", {"error": "Wrong username or password."}, 401)
    failed_logins.reset(limit_key)
    log_in(request, user)
    logger.info("User %s logged in", user["username"])
    return go("/")


@router.post("/logout")
def logout(request: Request, csrf: str = Form(max_length=64)):
    """End the session."""
    check_csrf(request, csrf)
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
    context = {"users": users.list_users(), "roles": users.ROLES, "error": None, "done": f"User {username} created."}
    return page(request, "users.html", context)
