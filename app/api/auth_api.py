"""JSON login, self-registration and user management (docs/API.md).

GET    /api/v1/auth/state                public: CSRF token for the login / register forms,
                                         and whether registration is open
POST   /api/v1/auth/login                {username, password}
POST   /api/v1/auth/register             {username, password, note}: creates a *pending* viewer
POST   /api/v1/auth/logout
GET    /api/v1/users                     admin: all accounts, pending requests first
POST   /api/v1/users                     admin: create an active account
POST   /api/v1/users/{name}/approve      admin: {role}: a pending account becomes active
PATCH  /api/v1/users/{name}              admin: {role}
DELETE /api/v1/users/{name}              admin: delete, or reject a pending request

Every POST / PATCH / DELETE needs the header X-CSRF-Token (the token from /auth/state
before login, from /session after login, because login starts a fresh session).
"""
import logging

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app import config
from app.security import users
from app.security.login_flow import attempt_login
from app.security.rate_limit import registrations
from app.security.sessions import check_csrf, csrf_token, current_user, log_out, require_role

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1")
admin_only = require_role("admin")
ROLE_PATTERN = "^(admin|analyst|viewer)$"


class LoginBody(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class RegisterBody(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    note: str = Field(default="", max_length=users.NOTE_MAX_LENGTH)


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
        "user": {"username": user["username"], "role": user["role"]} if user else None,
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
    return {"username": user["username"], "role": user["role"], "csrfToken": csrf_token(request)}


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
    try:
        users.register_user(body.username, body.password, body.note)
    except ValueError as problem:
        return error(400, "INVALID_REGISTRATION", str(problem))
    logger.info("New account request %s from %s", body.username.strip().lower(), address)
    return {"status": "pending", "message": "Request received. An admin must approve it before you can log in."}


@router.post("/auth/logout")
def logout(request: Request):
    check_header_csrf(request)
    log_out(request)
    return {"status": "logged-out"}


@router.get("/users")
def list_users(admin=Depends(admin_only)):
    return [{"username": row["username"], "role": row["role"], "status": row["status"], "note": row["note"],
             "createdAt": row["created_at"]} for row in users.list_users()]


@router.post("/users", status_code=201)
def create_user(request: Request, body: NewUserBody, admin=Depends(admin_only)):
    check_header_csrf(request)
    try:
        users.create_user(body.username, body.password, body.role)
    except ValueError as problem:
        return error(400, "INVALID_USER", str(problem))
    logger.info("Admin %s created user %s with role %s", admin["username"], body.username.strip().lower(), body.role)
    return {"status": "created"}


def user_change(request, admin, action, *args):
    """Run one admin change and turn its errors into our JSON error shape."""
    check_header_csrf(request)
    try:
        action(*args)
    except LookupError as problem:
        return error(404, "NOT_FOUND", str(problem))
    except ValueError as problem:
        return error(400, "INVALID_CHANGE", str(problem))
    logger.info("Admin %s: %s %s", admin["username"], action.__name__, args[0])
    return {"status": "ok"}


@router.post("/users/{username}/approve")
def approve(username: str, request: Request, body: RoleBody, admin=Depends(admin_only)):
    return user_change(request, admin, users.approve_user, username, body.role)


@router.patch("/users/{username}")
def change_role(username: str, request: Request, body: RoleBody, admin=Depends(admin_only)):
    return user_change(request, admin, users.set_role, username, body.role, admin["username"])


@router.delete("/users/{username}")
def delete(username: str, request: Request, admin=Depends(admin_only)):
    return user_change(request, admin, users.delete_user, username, admin["username"])
