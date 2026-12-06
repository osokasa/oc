"""Login sessions, role checks and CSRF protection.

After login the user's name and role are kept in a signed cookie
(Starlette SessionMiddleware). The cookie cannot be changed by the browser,
because the signature would no longer match SESSION_SECRET.
"""
import hmac
import secrets

from fastapi import Request

from app import config
from app.core.time_utils import now_utc
from app.security import audit
from app.security.users import count_users, find_user


class LoginRequired(Exception):
    """Raised when a page or API call needs a logged-in user."""


class PermissionDenied(Exception):
    """Raised when the user is logged in but their role may not do this."""


class AdminLocked(Exception):
    """An admin page or API needs the password again (see unlock_admin)."""


def log_in(request: Request, user):
    """Start a fresh session for the user, with a new CSRF token."""
    request.session.clear()  # a fresh session after login (prevents session fixation)
    request.session["username"] = user["username"]
    request.session["csrf"] = secrets.token_hex(16)


def log_out(request: Request):
    """Forget everything in the session."""
    request.session.clear()


def current_user(request: Request):
    """The logged-in user, or None. The role is read from the database every time,
    so a removed or downgraded account loses its rights at once."""
    username = request.session.get("username")
    if not username:
        return None
    user = find_user(username)
    if user is None or user["status"] != "active":
        request.session.clear()
        return None
    return {"username": user["username"], "role": user["role"],
            "termsAccepted": user["terms_version"] == config.TERMS_VERSION}


def require_user(request: Request):
    """FastAPI dependency: any logged-in user."""
    user = current_user(request)
    if user is None:
        raise LoginRequired()
    return user


def require_role(*roles):
    """FastAPI dependency factory: the user must have one of these roles."""
    def check(request: Request):
        """The real check: logged in and one of the allowed roles."""
        user = require_user(request)
        if user["role"] not in roles:
            audit.record(request, "ACCESS_DENIED", target=request.url.path, detail=f"role {user['role']}",
                         outcome="denied")
            raise PermissionDenied()
        return user
    return check


def admin_unlocked_until(request: Request):
    """Unix time until which the admin pages are open in this session (0 = locked)."""
    return float(request.session.get("admin_until", 0))


def unlock_admin(request: Request):
    """Open the admin pages for ADMIN_UNLOCK_MINUTES (the caller has checked the password)."""
    until = now_utc().timestamp() + config.ADMIN_UNLOCK_MINUTES * 60
    request.session["admin_until"] = until
    return until


def lock_admin(request: Request):
    request.session.pop("admin_until", None)


def session_info(request: Request, user):
    """What the frontend needs to know about the logged-in user (no secrets)."""
    info = {"username": user["username"], "role": user["role"], "termsAccepted": user["termsAccepted"]}
    if user["role"] == "admin":
        info["pendingCount"] = count_users("pending")
        until = admin_unlocked_until(request)
        info["adminUnlockedUntil"] = until if until > now_utc().timestamp() else None
    return info


def require_unlocked_admin(request: Request):
    """FastAPI dependency for the admin panel: admin role AND the password typed again recently.
    Someone at an admin's unlocked computer still cannot open the panel."""
    user = require_role("admin")(request)
    if admin_unlocked_until(request) <= now_utc().timestamp():
        raise AdminLocked()
    return user


def csrf_token(request: Request):
    """Secret value put in every form. Another website cannot know it."""
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_hex(16)
    return request.session["csrf"]


def check_csrf(request: Request, sent_token):
    """Stop the request if the form did not send our CSRF token."""
    expected = request.session.get("csrf", "")
    if not expected or not hmac.compare_digest(expected, sent_token or ""):
        raise PermissionDenied()
