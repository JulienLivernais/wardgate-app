import httpx
import pytest

from app.core import http_client
from app.core.config import settings
from app.core.http_client import FetchError, format_host_header, format_netloc, safe_fetch
from app.core.url_guard import SafeTarget, UnsafeURLError, check_url


PUBLIC_IP = "93.184.215.14"
RealClient = httpx.Client


# Fake server setup
def fake_check_url(url: str) -> SafeTarget:
    target_host = httpx.URL(url).host
    if target_host == "site.test":
        scheme = httpx.URL(url).scheme
        port = 443 if scheme == "https" else 80
        return SafeTarget(scheme=scheme, host="site.test", port=port, ips=[PUBLIC_IP])
    return check_url(url)


def use_fake_server(monkeypatch, handler):
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(http_client, "check_url", fake_check_url)
    monkeypatch.setattr(http_client.httpx, "Client", lambda **kwargs: RealClient(transport=transport, **kwargs))


# Basic request
def test_returns_status_headers_and_body(monkeypatch):
    def handler(request):
        return httpx.Response(200, headers={"X-Test": "yes"}, content=b"hello")

    use_fake_server(monkeypatch, handler)
    result = safe_fetch("http://site.test/")

    assert result.status_code == 200
    assert result.headers["x-test"] == "yes"
    assert result.body == b"hello"
    assert result.redirects == []


def test_connects_to_verified_ip_with_host_header(monkeypatch):
    seen = {}

    def handler(request):
        seen["ip"] = request.url.host
        seen["host"] = request.headers["host"]
        seen["user_agent"] = request.headers["user-agent"]
        return httpx.Response(200)

    use_fake_server(monkeypatch, handler)
    safe_fetch("http://site.test/page")

    assert seen["ip"] == PUBLIC_IP
    assert seen["host"] == "site.test"
    assert seen["user_agent"] == settings.USER_AGENT


def test_https_sends_sni_hostname(monkeypatch):
    seen = {}

    def handler(request):
        seen["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200)

    use_fake_server(monkeypatch, handler)
    safe_fetch("https://site.test/")

    assert seen["sni"] == "site.test"


def test_extra_headers_are_sent(monkeypatch):
    seen = {}

    def handler(request):
        seen["origin"] = request.headers.get("origin")
        return httpx.Response(200)

    use_fake_server(monkeypatch, handler)
    safe_fetch("http://site.test/", extra_headers={"Origin": "https://other.example"})

    assert seen["origin"] == "https://other.example"


def test_keeps_every_set_cookie(monkeypatch):
    def handler(request):
        return httpx.Response(200, headers=[("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")])

    use_fake_server(monkeypatch, handler)
    result = safe_fetch("http://site.test/")

    assert result.headers.get_list("set-cookie") == ["a=1", "b=2"]


# Redirects
def test_follows_redirect(monkeypatch):
    def handler(request):
        if request.url.path == "/old":
            return httpx.Response(301, headers={"Location": "/new"})
        return httpx.Response(200)

    use_fake_server(monkeypatch, handler)
    result = safe_fetch("http://site.test/old")

    assert result.status_code == 200
    assert result.url == "http://site.test/new"
    assert result.redirects == ["http://site.test/new"]


def test_does_not_follow_redirect_when_disabled(monkeypatch):
    def handler(request):
        return httpx.Response(301, headers={"Location": "https://site.test/"})

    use_fake_server(monkeypatch, handler)
    result = safe_fetch("http://site.test/", follow_redirects=False)

    assert result.status_code == 301
    assert result.headers["location"] == "https://site.test/"


def test_too_many_redirects(monkeypatch):
    def handler(request):
        return httpx.Response(302, headers={"Location": "/loop"})

    use_fake_server(monkeypatch, handler)

    with pytest.raises(FetchError):
        safe_fetch("http://site.test/loop")


def test_redirect_to_internal_address_is_blocked(monkeypatch):
    def handler(request):
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/admin"})

    use_fake_server(monkeypatch, handler)

    with pytest.raises(UnsafeURLError):
        safe_fetch("http://site.test/")


# Limits and errors
def test_body_is_limited(monkeypatch):
    def handler(request):
        return httpx.Response(200, content=b"x" * 1_000_000)

    use_fake_server(monkeypatch, handler)
    result = safe_fetch("http://site.test/")

    assert len(result.body) == settings.MAX_RESPONSE_BYTES


def test_timeout_raises_fetch_error(monkeypatch):
    def handler(request):
        raise httpx.ReadTimeout("timed out", request=request)

    use_fake_server(monkeypatch, handler)

    with pytest.raises(FetchError, match="did not respond"):
        safe_fetch("http://site.test/")


def test_connection_error_raises_fetch_error(monkeypatch):
    def handler(request):
        raise httpx.ConnectError("connection refused", request=request)

    use_fake_server(monkeypatch, handler)

    with pytest.raises(FetchError, match="Could not connect"):
        safe_fetch("http://site.test/")


# Helpers
def test_format_netloc_ipv4():
    assert format_netloc("93.184.215.14", 443) == "93.184.215.14:443"


def test_format_netloc_ipv6():
    assert format_netloc("2001:db8::1", 443) == "[2001:db8::1]:443"


def test_host_header_without_default_port():
    target = SafeTarget(scheme="https", host="site.test", port=443, ips=[PUBLIC_IP])
    assert format_host_header(target) == "site.test"


def test_host_header_with_other_port():
    target = SafeTarget(scheme="http", host="site.test", port=443, ips=[PUBLIC_IP])
    assert format_host_header(target) == "site.test:443"