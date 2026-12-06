"""One place that talks HTTP to the providers.

Every provider file calls get_json() or post_form(). Errors become a
SourceError with a short status, so a failing provider never crashes the scan.
Error messages never contain the URL, because some URLs carry an API key (Shodan, Pulsedive send it
as ?key=). The original requests error is dropped ("from None"), so it cannot reach a traceback in the log.
All provider URLs are https://, so the data travels encrypted.
"""
import requests

from app import config

USER_AGENT = "Omicron-EASM/1.0 (passive research)"


class SourceError(Exception):
    """A provider did not give us data. `status` is FAILED, TIMEOUT or RATE_LIMITED."""

    def __init__(self, status, message):
        """Keep the status and the message."""
        super().__init__(message)
        self.status = status
        self.message = message


def get_json(url, params=None, headers=None, timeout=None):
    """GET a URL and return the JSON body. Returns None when the provider has no data (404)."""
    return send("GET", url, params=params, headers=headers, timeout=timeout)


def post_form(url, form, headers=None, timeout=None):
    """POST a form (key=value) and return the JSON body."""
    return send("POST", url, data=form, headers=headers, timeout=timeout)


def send(method, url, params=None, data=None, headers=None, timeout=None):
    """Make the HTTP request with a timeout and no redirects."""
    headers = {"User-Agent": USER_AGENT, **(headers or {})}
    try:
        response = requests.request(
            method, url, params=params, data=data, headers=headers,
            timeout=timeout or config.REQUEST_TIMEOUT, allow_redirects=False,
        )
    except requests.Timeout:
        raise SourceError("TIMEOUT", "The provider did not answer in time.") from None
    except requests.RequestException:
        raise SourceError("FAILED", "The provider could not be reached.") from None
    return read_answer(response)


def read_answer(response):
    """Turn the HTTP status into data or a SourceError."""
    if response.status_code == 404:
        return None
    if response.status_code == 429:
        raise SourceError("RATE_LIMITED", "The provider says we sent too many requests.")
    if response.status_code in (401, 403):
        raise SourceError("FAILED", "The provider rejected the API key, or our plan does not include this data.")
    if response.status_code != 200:
        raise SourceError("FAILED", f"The provider answered with HTTP {response.status_code}.")
    try:
        return response.json()
    except ValueError:
        raise SourceError("FAILED", "The provider sent an answer that is not JSON.") from None
