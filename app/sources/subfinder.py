"""Subfinder (ProjectDiscovery): a free command-line tool that collects subdomains
from dozens of passive sources at once. It must be installed separately:
https://github.com/projectdiscovery/subfinder/releases  (or: go install ...subfinder@latest)

We run it as a separate program. The domain is passed as a separate argument
(never through a shell), and it was already checked by domain_check.py,
so it cannot be used to run other commands.
Subfinder is passive by default: it does not resolve or contact the target.
"""
import json
import os
import shutil
# subprocess runs only the subfinder program, with a fixed argument list and no shell.
import subprocess  # nosec B404

from app.core.domain_check import belongs_to
from app.sources.http_client import SourceError

MAX_SECONDS = 90


def find_program():
    """Path of subfinder.exe from SUBFINDER_PATH in .env, or from the PATH, or None."""
    configured = os.getenv("SUBFINDER_PATH", "").strip()
    if configured and os.path.isfile(configured):
        return configured
    return shutil.which("subfinder")


def find_hosts(domain, program):
    """Run subfinder for the domain and read its output."""
    command = [program, "-d", domain, "-silent", "-oJ", "-timeout", "20", "-max-time", "1"]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=MAX_SECONDS, check=False)  # nosec B603
    except subprocess.TimeoutExpired:
        raise SourceError("TIMEOUT", "Subfinder did not finish in time.")
    except OSError:
        raise SourceError("FAILED", "Subfinder could not be started.")
    return parse_output(result.stdout, domain)


def parse_output(output, domain):
    """Subfinder prints one JSON object per line: {"host": "...", "source": "..."}."""
    hosts = []
    for line in output.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        hostname = str(item.get("host", "")).lower()
        if belongs_to(hostname, domain) and "_" not in hostname:
            hosts.append({"hostname": hostname, "ip": None, "provider": "Subfinder", "lastSeen": None})
    return hosts
