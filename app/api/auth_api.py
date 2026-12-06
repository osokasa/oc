"""JSON login, self-registration and user management (docs/API.md).

GET    /api/v1/auth/state                public: CSRF token for the login / register forms,
                                         whether registration is open, the terms version
POST   /api/v1/auth/login                {username, password}
POST   /api/v1/auth/register             {username, password, note, acceptTerms, termsVersion}:
                                         creates a *pending* viewer
POST   /api/v1/auth/accept-terms         {termsVersion}: accounts made before the terms existed
POST   /api/v1/auth/logout
GET    /api/v1/me/activity               the logged-in user's own activity log entries
GET    /api/v1/users                     admin*: all accounts, pending requests first
POST   /api/v1/users                     admin*: create an active account
POST   /api/v1/users/{name}/approve      admin*: {role}: a pending account becomes active
PATCH  /api/v1/users/{name}              admin*: {role}
DELETE /api/v1/users/{name}              admin*: delete, or reject a pending request

admin* = admin role AND the password typed again in the last ADMIN_UNLOCK_MINUTES
(POST /api/v1/admin/unlock), otherwise 403 ADMIN_LOCKED.

Every POST / PATCH / DELETE needs the header X-CSRF-Token (the token from /auth/state
before login, from /session after login, because login starts a fresh session).
"""
import logging

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import config
from app.security import audit, users
from app.security.login_flow import attempt_login
from app.security.rate_limit import registrations
from app.security.sessions import (
    check_csrf, csrf_token, current_user, log_out, require_unlocked_admin, require_user, session_info,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1")
admin_only = require_unlocked_admin
ROLE_PATTERN = "^(admin|analyst|viewer)$"


class LoginBody(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class RegisterBody(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    note: str = Field(default="", max_length=users.NOTE_MAX_LENGTH)
    acceptTerms: bool = False
    termsVersion: str = Field(default="", max_length=20)


class TermsBody(BaseModel):
    termsVersion: str = Field(max_length=20)


class RoleBody(BaseModel):
    role: str = Field(pattern=ROLE_PATTERN)


class NewUserBody(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    role: str = Field(pattern=ROLE_PATTERN)


def error(status_code, code, message):
    return JSONResponse(status_code=status_code, content={"code": code, "message": message})


def check_header_csrf(request: Request):
    check_csrf(request, request.headers.get("X-CSRF-Token"))


@router.get("/auth/state")
def auth_state(request: Request):
    """Public. The CSRF token the login and register forms must send, and who is logged in."""
    user = current_user(request)
    return {
        "csrfToken": csrf_token(request),
        "registrationOpen": config.ALLOW_REGISTRATION,
        "termsVersion": config.TERMS_VERSION,
        "user": session_info(request, user) if user else None,
    }


@router.post("/auth/login")
def login(request: Request, body: LoginBody):
    """Same rules as the /login form: lockout after 5 wrong passwords, pending accounts refused."""
    check_header_csrf(request)
    result, user = attempt_login(request, body.username, body.password)
    if result == "blocked":
        return error(429, "RATE_LIMITED", "Too many wrong passwords. Wait 10 minutes.")
    if result == "bad":
        return error(401, "BAD_LOGIN", "Wrong username or password.")
    if result == "pending":
        return error(403, "ACCOUNT_PENDING", "Your account is waiting for an admin's approval.")
    return {**session_info(request, current_user(request)), "csrfToken": csrf_token(request)}


@router.post("/auth/register", status_code=201)
def register(request: Request, body: RegisterBody):
    """Self-registration. The account is pending: it cannot log in until an admin approves it."""
    check_header_csrf(request)
    if not config.ALLOW_REGISTRATION:
        return error(403, "REGISTRATION_CLOSED", "Registration is turned off. Ask an admin for an account.")
    address = request.client.host if request.client else "unknown address"
    if registrations.is_blocked(address):
        return error(429, "RATE_LIMITED", "Too many registration requests. Try again in an hour.")
    registrations.add(address)  # every attempt counts, so the form cannot be used to probe names
    if not body.acceptTerms or body.termsVersion != config.TERMS_VERSION:
        return error(400, "TERMS_REQUIRED", "Accept the terms of use and the activity log notice first.")
    try:
        users.register_user(body.username, body.password, body.note, config.TERMS_VERSION)
    except ValueError as problem:
        return error(400, "INVALID_REGISTRATION", str(problem))
    name = body.username.strip().lower()
    logger.info("New account request %s from %s", name, address)
    audit.record(request, "REGISTER", username=name, detail=f"terms {config.TERMS_VERSION}")
    return {"status": "pending", "message": "Request received. An admin must approve it before you can log in."}


@router.post("/auth/accept-terms")
def accept_terms(request: Request, body: TermsBody, user=Depends(require_user)):
    """Accounts made by an admin (or before the terms existed) accept the terms at their first login."""
    check_header_csrf(request)
    if body.termsVersion != config.TERMS_VERSION:
        return error(409, "TERMS_OUTDATED", "The terms of use changed. Reload the page and read them again.")
    users.accept_terms(user["username"], config.TERMS_VERSION)
    audit.record(request, "TERMS_ACCEPTED", detail=f"terms {config.TERMS_VERSION}")
    return {"status": "accepted", "termsVersion": config.TERMS_VERSION}


@router.post("/auth/logout")
def logout(request: Request):
    check_header_csrf(request)
    if current_user(request):
        audit.record(request, "LOGOUT")
    log_out(request)
    return {"status": "logged-out"}


@router.get("/me/activity")
def my_activity(user=Depends(require_user)):
    """Your own activity log entries (newest 100): everyone may see what is recorded about them."""
    return audit.entries(username=user["username"], limit=100)


@router.get("/users")
def list_users(admin=Depends(admin_only)):
    return [{"username": row["username"], "role": row["role"], "status": row["status"], "note": row["note"],
             "createdAt": row["created_at"], "termsAccepted": row["terms_version"] == config.TERMS_VERSION,
             "termsAcceptedAt": row["terms_accepted_at"] or None} for row in users.list_users()]


@router.post("/users", status_code=201)
def create_user(request: Request, body: NewUserBody, admin=Depends(admin_only)):
    check_header_csrf(request)
    try:
        users.create_user(body.username, body.password, body.role)
    except ValueError as problem:
        return error(400, "INVALID_USER", str(problem))
    logger.info("Admin %s created user %s with role %s", admin["username"], body.username.strip().lower(), body.role)
    audit.record(request, "USER_CREATED", target=body.username.strip().lower(), detail=f"role {body.role}")
    return {"status": "created"}


def user_change(request, admin, log_action, detail, action, *args):
    """Run one admin change, log it, and turn its errors into our JSON error shape."""
    check_header_csrf(request)
    target = args[0].strip().lower()
    try:
        action(*args)
    except LookupError as problem:
        return error(404, "NOT_FOUND", str(problem))
    except ValueError as problem:
        audit.record(request, log_action, target=target, detail=str(problem), outcome="failed")
        return error(400, "INVALID_CHANGE", str(problem))
    logger.info("Admin %s: %s %s", admin["username"], action.__name__, target)
    audit.record(request, log_action, target=target, detail=detail)
    return {"status": "ok"}


@router.post("/users/{username}/approve")
def approve(username: str, request: Request, body: RoleBody, admin=Depends(admin_only)):
    return user_change(request, admin, "USER_APPROVED", f"role {body.role}", users.approve_user, username, body.role)


@router.patch("/users/{username}")
def change_role(username: str, request: Request, body: RoleBody, admin=Depends(admin_only)):
    old = users.find_user(username)
    detail = f"{old['role'] if old else '?'} -> {body.role}"
    return user_change(request, admin, "ROLE_CHANGED", detail, users.set_role, username, body.role, admin["username"])


@router.delete("/users/{username}")
def delete(username: str, request: Request, admin=Depends(admin_only)):
    old = users.find_user(username)
    log_action = "REQUEST_REJECTED" if old and old["status"] == "pending" else "USER_DELETED"
    return user_change(request, admin, log_action, f"role {old['role']}" if old else "", users.delete_user,
                       username, admin["username"])
