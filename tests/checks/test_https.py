import httpx
import pytest
from app.checks import https
from app.checks.https import check_hsts, check_https, check_https_available, check_https_redirect
from app.core.http_client import FetchError, FetchResult
from app.schemas.scan import CheckStatus, ScanStep


# Fake responses
def response(url: str, status_code: int = 200, headers: dict | None = None) -> FetchResult:
    return FetchResult(url=url, status_code=status_code, headers=httpx.Headers(headers or {}), body=b"")


def fake_http_answer(status_code: int, location: str | None = None):
    headers = {"Location": location} if location else {}
    return lambda url, **kwargs: response(url, status_code, headers)


def fake_http_no_answer(url: str, **kwargs) -> FetchResult:
    raise FetchError("connection refused")


# Main
def test_check_https_returns_three_results(monkeypatch):
    monkeypatch.setattr(https, "safe_fetch", fake_http_answer(301, "https://site.test/"))
    results = check_https(response("https://site.test/"))
    assert len(results) == 3
    assert all(r.step == ScanStep.HTTPS for r in results)


# HTTPS available
def test_https_available_pass():
    assert check_https_available(response("https://site.test/")).status == CheckStatus.PASS


def test_https_available_fail():
    assert check_https_available(response("http://site.test/")).status == CheckStatus.FAIL


# HTTP to HTTPS redirect
@pytest.mark.parametrize("status_code", [301, 308])
def test_redirect_permanent_pass(monkeypatch, status_code):
    monkeypatch.setattr(https, "safe_fetch", fake_http_answer(status_code, "https://site.test/"))
    assert check_https_redirect("https://site.test/").status == CheckStatus.PASS


@pytest.mark.parametrize("status_code", [302, 307])
def test_redirect_temporary_warning(monkeypatch, status_code):
    monkeypatch.setattr(https, "safe_fetch", fake_http_answer(status_code, "https://site.test/"))
    assert check_https_redirect("https://site.test/").status == CheckStatus.WARNING


def test_no_redirect_fail(monkeypatch):
    monkeypatch.setattr(https, "safe_fetch", fake_http_answer(200))
    assert check_https_redirect("https://site.test/").status == CheckStatus.FAIL


def test_redirect_to_http_fail(monkeypatch):
    monkeypatch.setattr(https, "safe_fetch", fake_http_answer(301, "http://other.test/"))
    assert check_https_redirect("https://site.test/").status == CheckStatus.FAIL


def test_http_unreachable_not_applicable(monkeypatch):
    monkeypatch.setattr(https, "safe_fetch", fake_http_no_answer)
    assert check_https_redirect("https://site.test/").status == CheckStatus.NOT_APPLICABLE


# HSTS
def test_hsts_pass():
    headers = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains"}
    assert check_hsts(response("https://site.test/", headers=headers)).status == CheckStatus.PASS


def test_hsts_warning_short_max_age():
    headers = {"Strict-Transport-Security": "max-age=86400"}
    assert check_hsts(response("https://site.test/", headers=headers)).status == CheckStatus.WARNING


def test_hsts_warning_no_max_age():
    headers = {"Strict-Transport-Security": "includeSubDomains"}
    assert check_hsts(response("https://site.test/", headers=headers)).status == CheckStatus.WARNING


def test_hsts_fail_max_age_zero():
    headers = {"Strict-Transport-Security": "max-age=0"}
    assert check_hsts(response("https://site.test/", headers=headers)).status == CheckStatus.FAIL


def test_hsts_fail_missing():
    assert check_hsts(response("https://site.test/")).status == CheckStatus.FAIL


def test_hsts_not_applicable_over_http():
    assert check_hsts(response("http://site.test/")).status == CheckStatus.NOT_APPLICABLE