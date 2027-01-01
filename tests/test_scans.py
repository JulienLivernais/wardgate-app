import httpx
import pytest
from fastapi.testclient import TestClient
from app.core.http_client import FetchError, FetchResult
from app.main import app
from app.services import scanner
from app.checks import https


client = TestClient(app)


# Fake responses
def fake_fetch_ok(url: str, **kwargs) -> FetchResult:
    return FetchResult(
        url=url,
        status_code=200,
        headers=httpx.Headers({"X-Content-Type-Options": "nosniff"}),
        body=b"",
    )


def fake_fetch_timeout(url: str, **kwargs) -> FetchResult:
    raise FetchError("example.com did not respond in time.")


# App is running
def test_app_is_running():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


# POST /scans
def test_scan_returns_report(monkeypatch):
    monkeypatch.setattr(scanner, "safe_fetch", fake_fetch_ok)
    monkeypatch.setattr(https, "safe_fetch", fake_fetch_ok)

    response = client.post("/scans", json={"url": "https://example.com"})

    assert response.status_code == 200
    data = response.json()
    assert data["url"] == "https://example.com/"
    assert "scanned_at" in data
    assert len(data["checks"]) == 9
    assert data["recommendations"] == []


@pytest.mark.parametrize("url", ["not-a-url", "ftp://example.com", ""])
def test_scan_invalid_url_returns_422(url):
    response = client.post("/scans", json={"url": url})
    assert response.status_code == 422


def test_scan_missing_url_returns_422():
    response = client.post("/scans", json={})
    assert response.status_code == 422


@pytest.mark.parametrize("url", ["http://127.0.0.1", "http://169.254.169.254/latest/meta-data/"])
def test_scan_internal_address_returns_400(url):
    response = client.post("/scans", json={"url": url})
    assert response.status_code == 400
    assert "non-public" in response.json()["detail"]


def test_scan_unreachable_site_returns_502(monkeypatch):
    monkeypatch.setattr(scanner, "safe_fetch", fake_fetch_timeout)

    response = client.post("/scans", json={"url": "https://example.com"})

    assert response.status_code == 502
    assert "did not respond" in response.json()["detail"]