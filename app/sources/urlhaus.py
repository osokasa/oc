"""abuse.ch URLhaus: a database of URLs that spread malware or phishing. Key: URLHAUS_AUTH_KEY.

We ask about our own domain (is someone using our server to spread malware?)
and about lookalike domains (are they already used for attacks?).
"""
from app.sources.http_client import post_form

URL = "https://urlhaus-api.abuse.ch/v1/host/"


def check_host(host, auth_key):
    """{"urls": total malicious URLs, "online": how many still work}, or None if never reported."""
    body = post_form(URL, {"host": host}, headers={"Auth-Key": auth_key})
    return parse_host(body or {})


def parse_host(body):
    """URLhaus answer -> number of listed URLs and how many are still online."""
    if body.get("query_status") != "ok":
        return None
    urls = body.get("urls") or []
    online = sum(1 for item in urls if item.get("url_status") == "online")
    return {"urls": int(body.get("url_count") or len(urls)), "online": online}
