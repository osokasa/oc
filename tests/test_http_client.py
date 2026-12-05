"""get_json() must turn every provider problem into a clear SourceError."""
import pytest
import requests

from app.sources import http_client
from app.sources.http_client import SourceError, get_json, post_form

SECRET_URL = "https://api.example.test/data?key=SECRET123"


class FakeResponse:
    def __init__(self, status_code, body=None):
        self.status_code = status_code
        self.body = body

    def json(self):
        if self.body is None:
            raise ValueError("not JSON")
        return self.body


def fake_requests(monkeypatch, response=None, error=None):
    def fake_request(method, url, **kwargs):
        if error:
            raise error
        return response
    monkeypatch.setattr(http_client.requests, "request", fake_request)


def test_returns_json_body(monkeypatch):
    fake_requests(monkeypatch, FakeResponse(200, {"ok": True}))
    assert get_json(SECRET_URL) == {"ok": True}


def test_404_means_no_data(monkeypatch):
    fake_requests(monkeypatch, FakeResponse(404))
    assert get_json(SECRET_URL) is None


@pytest.mark.parametrize("status_code, expected", [(429, "RATE_LIMITED"), (401, "FAILED"), (403, "FAILED"), (500, "FAILED")])
def test_http_errors(monkeypatch, status_code, expected):
    fake_requests(monkeypatch, FakeResponse(status_code))
    with pytest.raises(SourceError) as error:
        get_json(SECRET_URL)
    assert error.value.status == expected
    assert "SECRET123" not in error.value.message


def test_timeout(monkeypatch):
    fake_requests(monkeypatch, error=requests.Timeout(SECRET_URL))
    with pytest.raises(SourceError) as error:
        get_json(SECRET_URL)
    assert error.value.status == "TIMEOUT"
    assert "SECRET123" not in error.value.message


def test_connection_error(monkeypatch):
    fake_requests(monkeypatch, error=requests.ConnectionError(SECRET_URL))
    with pytest.raises(SourceError) as error:
        get_json(SECRET_URL)
    assert error.value.status == "FAILED"


def test_answer_that_is_not_json(monkeypatch):
    fake_requests(monkeypatch, FakeResponse(200, body=None))
    with pytest.raises(SourceError) as error:
        get_json(SECRET_URL)
    assert error.value.status == "FAILED"


def test_post_form_uses_the_same_error_rules(monkeypatch):
    fake_requests(monkeypatch, FakeResponse(429))
    with pytest.raises(SourceError) as error:
        post_form(SECRET_URL, {"host": "example.com"})
    assert error.value.status == "RATE_LIMITED"
