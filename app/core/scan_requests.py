"""Starting a scan: every check in one place, used by both the web pages and the JSON API.

Order of checks: valid domain -> valid aliases -> may this user scan it? ->
not too many scans -> not already running. Only then the scan starts.
"""
import logging

from app.core import database
from app.core.domain_check import check_aliases, check_domain
from app.core.scan_runner import new_scan_job, run_scan
from app.core.scope import can_scan
from app.security.rate_limit import started_scans

logger = logging.getLogger(__name__)


class ScanRequestError(Exception):
    """A scan cannot start: HTTP status, error code and a readable message."""

    def __init__(self, status_code, code, message):
        """Keep the status, code and message."""
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def start_scan(user, domain_text, aliases_text, background_tasks):
    """Check everything, save the job and start the scan in the background."""
    domain, problem = check_domain(domain_text)
    if problem:
        raise ScanRequestError(400, "INVALID_DOMAIN", problem)
    aliases, problem = check_aliases(aliases_text, domain)
    if problem:
        raise ScanRequestError(400, "INVALID_ALIAS", problem)
    allowed, reason = can_scan(user, domain)
    if not allowed:
        raise ScanRequestError(403, "OUT_OF_SCOPE", reason)
    if started_scans.is_blocked(user["username"]):
        raise ScanRequestError(429, "RATE_LIMITED", "Too many scans in 10 minutes. Wait a little and try again.")
    if database.is_running(domain):
        raise ScanRequestError(409, "SCAN_IN_PROGRESS", f"A scan for {domain} is already running.")

    job = new_scan_job(domain, aliases, user["username"])
    database.save_job(job)
    started_scans.add(user["username"])
    logger.info("User %s started scan %s for %s", user["username"], job["id"], domain)
    background_tasks.add_task(run_scan, job)
    return job
