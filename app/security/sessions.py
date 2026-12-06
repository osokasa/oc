"""Login sessions, role checks and CSRF protection.

After login the user's name and role are kept in a signed cookie
(Starlette SessionMiddleware). The cookie cannot be changed by the browser,
because the signature would no longer match SESSION_SECRET.
"""
import hmac
import secrets

from fastapi import Request

from app.security.users import find_user


class LoginRequired(Exception):
    """Raised when a page or API call needs a logged-in user."""


class PermissionDenied(Exception):
    """Raised when the user is logged in but their role may not do this."""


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
    return {"username": user["username"], "role": user["role"]}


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
            raise PermissionDenied()
        return user
    return check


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
