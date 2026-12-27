import httpx

from app.checks.headers import (
    check_clickjacking,
    check_content_type_options,
    check_csp,
    check_headers,
    check_permissions_policy,
    check_referrer_policy,
    check_server_info,
)
from app.schemas.scan import CheckStatus, ScanStep


# Main function
def test_check_headers_returns_six_results():
    results = check_headers(httpx.Headers({}))
    assert len(results) == 6
    assert all(r.step == ScanStep.HEADERS for r in results)


def test_check_headers_all_missing():
    results = check_headers(httpx.Headers({}))
    statuses = {r.id: r.status for r in results}
    assert statuses["csp"] == CheckStatus.FAIL
    assert statuses["clickjacking"] == CheckStatus.FAIL
    assert statuses["x_content_type_options"] == CheckStatus.FAIL
    assert statuses["referrer_policy"] == CheckStatus.FAIL
    assert statuses["permissions_policy"] == CheckStatus.FAIL
    assert statuses["server_info"] == CheckStatus.PASS


# Content-Security-Policy
def test_csp_pass():
    headers = httpx.Headers({"Content-Security-Policy": "default-src 'self'"})
    assert check_csp(headers).status == CheckStatus.PASS


def test_csp_warning_unsafe_inline():
    headers = httpx.Headers({"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"})
    assert check_csp(headers).status == CheckStatus.WARNING


def test_csp_warning_report_only():
    headers = httpx.Headers({"Content-Security-Policy-Report-Only": "default-src 'self'"})
    assert check_csp(headers).status == CheckStatus.WARNING


def test_csp_fail():
    assert check_csp(httpx.Headers({})).status == CheckStatus.FAIL


# Clickjacking
def test_clickjacking_pass_frame_ancestors():
    headers = httpx.Headers({"Content-Security-Policy": "frame-ancestors 'none'"})
    assert check_clickjacking(headers).status == CheckStatus.PASS


def test_clickjacking_pass_x_frame_options():
    headers = httpx.Headers({"X-Frame-Options": "deny"})
    assert check_clickjacking(headers).status == CheckStatus.PASS


def test_clickjacking_warning_invalid_value():
    headers = httpx.Headers({"X-Frame-Options": "ALLOW-FROM https://example.com"})
    assert check_clickjacking(headers).status == CheckStatus.WARNING


def test_clickjacking_fail():
    assert check_clickjacking(httpx.Headers({})).status == CheckStatus.FAIL


# X-Content-Type-Options
def test_content_type_options_pass():
    headers = httpx.Headers({"X-Content-Type-Options": "nosniff"})
    assert check_content_type_options(headers).status == CheckStatus.PASS


def test_content_type_options_warning():
    headers = httpx.Headers({"X-Content-Type-Options": "yes"})
    assert check_content_type_options(headers).status == CheckStatus.WARNING


def test_content_type_options_fail():
    assert check_content_type_options(httpx.Headers({})).status == CheckStatus.FAIL


# Referrer-Policy
def test_referrer_policy_pass():
    headers = httpx.Headers({"Referrer-Policy": "strict-origin-when-cross-origin"})
    assert check_referrer_policy(headers).status == CheckStatus.PASS


def test_referrer_policy_last_value_counts():
    headers = httpx.Headers({"Referrer-Policy": "unsafe-url, no-referrer"})
    assert check_referrer_policy(headers).status == CheckStatus.PASS


def test_referrer_policy_warning():
    headers = httpx.Headers({"Referrer-Policy": "unsafe-url"})
    assert check_referrer_policy(headers).status == CheckStatus.WARNING


def test_referrer_policy_fail():
    assert check_referrer_policy(httpx.Headers({})).status == CheckStatus.FAIL


# Permissions-Policy
def test_permissions_policy_pass():
    headers = httpx.Headers({"Permissions-Policy": "camera=(), microphone=()"})
    assert check_permissions_policy(headers).status == CheckStatus.PASS


def test_permissions_policy_fail():
    assert check_permissions_policy(httpx.Headers({})).status == CheckStatus.FAIL


# Server information
def test_server_info_pass_no_version():
    headers = httpx.Headers({"Server": "railway-hikari"})
    assert check_server_info(headers).status == CheckStatus.PASS


def test_server_info_warning_version():
    headers = httpx.Headers({"Server": "nginx/1.18.0"})
    assert check_server_info(headers).status == CheckStatus.WARNING


def test_server_info_warning_powered_by():
    headers = httpx.Headers({"X-Powered-By": "Express"})
    assert check_server_info(headers).status == CheckStatus.WARNING