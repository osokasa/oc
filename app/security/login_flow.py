"""One login procedure for both the HTML form (/login) and the JSON API (/api/v1/auth/login),
so the lockout, the logging and the pending-account rule can never differ between them."""
import logging

from app.security import audit, users
from app.security.rate_limit import failed_logins
from app.security.sessions import log_in

logger = logging.getLogger(__name__)


def attempt_login(request, username, password):
    """Returns one of: ("ok", user), ("blocked", None), ("bad", None), ("pending", None).

    "pending" is only returned for the right password, so the answer never tells a stranger
    whether a username exists or is waiting for approval."""
    address = request.client.host if request.client else "unknown address"
    limit_key = f"{username.strip().lower()}|{address}"
    if failed_logins.is_blocked(limit_key):
        audit.record(request, "LOGIN_BLOCKED", username="", outcome="denied")
        return "blocked", None
    user = users.check_login(username, password)
    if user is None:
        failed_logins.add(limit_key)
        # The typed name is not logged: people sometimes type their password into the name field.
        logger.warning("Failed login from %s", address)
        audit.record(request, "LOGIN_FAILED", username="", outcome="failed")
        return "bad", None
    failed_logins.reset(limit_key)
    if user["status"] != "active":
        logger.info("Login refused for a pending account from %s", address)
        audit.record(request, "LOGIN_PENDING", username=user["username"], outcome="denied")
        return "pending", None
    log_in(request, user)
    logger.info("User %s logged in", user["username"])
    audit.record(request, "LOGIN_OK", username=user["username"])
    return "ok", user
