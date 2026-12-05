"""CISA KEV: the US government's list of CVEs that attackers are exploiting right now.

No key needed. The list is one public JSON file (about 1 MB), so we download it
at most once a day and keep a copy in cache/kev.json.
A CVE in this list is far more urgent than a CVE with a high score only (rule R13).
"""
import json
import time

from app import config
from app.sources.http_client import get_json

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE_FILE = config.PROJECT_FOLDER / "cache" / "kev.json"
MAX_AGE_SECONDS = 24 * 3600


def load_catalog():
    """{cve_id: {"dateAdded": ..., "ransomware": True/False}} for every exploited CVE."""
    if CACHE_FILE.exists() and time.time() - CACHE_FILE.stat().st_mtime < MAX_AGE_SECONDS:
        body = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    else:
        body = get_json(URL, timeout=30) or {}
        CACHE_FILE.parent.mkdir(exist_ok=True)
        CACHE_FILE.write_text(json.dumps(body), encoding="utf-8")
    return parse_catalog(body)


def parse_catalog(body):
    """KEV file -> {cve id: date added, used by ransomware?}."""
    catalog = {}
    for item in body.get("vulnerabilities", []):
        catalog[item["cveID"]] = {
            "dateAdded": item.get("dateAdded"),
            "ransomware": item.get("knownRansomwareCampaignUse") == "Known",
        }
    return catalog


def find_exploited(cve_ids):
    """The asked CVEs that are in the KEV list."""
    catalog = load_catalog()
    return {cve_id: catalog[cve_id] for cve_id in cve_ids if cve_id in catalog}
