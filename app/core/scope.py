"""Server-side authorization: who may scan which domain.

The check runs on the server for every scan request; hiding a button in the
page would not be enough, because anyone can send a request by hand.
"""
from app import config
from app.sources.demo_sources import is_demo_domain


def can_scan(user, domain):
    """Return (True, None) or (False, reason)."""
    if user["role"] == "viewer":
        return False, "Your role (viewer) can only read results."
    if is_demo_domain(domain):
        return True, None
    if user["role"] == "admin":
        return True, None
    allowlist = config.SCOPE_ALLOWLIST
    if "*" in allowlist or any(domain == item or domain.endswith("." + item) for item in allowlist):
        return True, None
    return False, "This domain is not in the approved scope (SCOPE_ALLOWLIST). Ask an admin."
