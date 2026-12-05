"""AbuseIPDB: has this IP been reported for attacks or spam? Key: ABUSEIPDB_API_KEY.

The answer is an "abuse confidence score" from 0 (clean) to 100 (very often reported).
"""
from app.sources.http_client import get_json

URL = "https://api.abuseipdb.com/api/v2/check"


def get_abuse_score(ip, api_key):
    """AbuseIPDB score of one IP (0 = clean, 100 = very often reported)."""
    headers = {"Key": api_key, "Accept": "application/json"}
    body = get_json(URL, params={"ipAddress": ip, "maxAgeInDays": 90}, headers=headers)
    if body is None:
        return 0
    return body.get("data", {}).get("abuseConfidenceScore", 0)
