"""Pulsedive: threat-intelligence risk level of a domain or IP. Key: PULSEDIVE_API_KEY.

The answer is one word: none, low, medium, high, critical (or unknown).
"""
from app.sources.http_client import get_json

URL = "https://pulsedive.com/api/info.php"
RISKY_LEVELS = ("medium", "high", "critical")


def get_risk(indicator, api_key):
    """Risk level text, or None if Pulsedive does not know the indicator."""
    body = get_json(URL, params={"indicator": indicator, "key": api_key})
    if body is None or "risk" not in body:
        return None
    return body["risk"]
