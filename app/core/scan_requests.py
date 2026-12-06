"""Starting a scan: every check in one place, used by both the web pages and the JSON API.

Order of checks: valid domain -> valid aliases -> may this user scan it? ->
not too many scans -> not already running. Only then the scan starts.
"""
import logging

from app.core import database
from app.core.domain_check import check_aliases, check_domain
from app.core.scan_runner import new_scan_job, run_scan
from app.core.scope import can_scan
from app.security import audit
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


def start_scan(user, domain_text, aliases_text, background_tasks, request=None):
    """Check everything, save the job and start the scan in the background.
    Started and refused scans both go to the activity log (refused ones show abuse)."""
    try:
        job = check_and_start(user, domain_text, aliases_text, background_tasks)
    except ScanRequestError as problem:
        audit.record(request, "SCAN_REFUSED", username=user["username"], target=str(domain_text)[:253],
                     detail=problem.code, outcome="denied")
        raise
    audit.record(request, "SCAN_STARTED", username=user["username"], target=job["rootDomain"], detail=job["id"])
    return job


def check_and_start(user, domain_text, aliases_text, background_tasks):
    """The checks in order; raises ScanRequestError at the first problem."""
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
