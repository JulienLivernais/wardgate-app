import pytest
from app.core import url_guard
from app.core.url_guard import UnsafeURLError, check_url, is_public_ip


# REJECTED URLs
# ///////////////////////////
@pytest.mark.parametrize("url", [
    "http://127.0.0.1",
    "http://10.0.0.5",
    "http://172.16.0.1",
    "http://192.168.1.1",
    "http://169.254.169.254/latest/meta-data/",
    "http://0.0.0.0",
    "http://100.64.0.1",
    "http://[::1]",
    "http://[::ffff:127.0.0.1]",
    "http://[fe80::1]",
])
def test_internal_addresses_are_rejected(url):
    with pytest.raises(UnsafeURLError):
        check_url(url)


@pytest.mark.parametrize("url", [
    "ftp://8.8.8.8",
    "file:///etc/passwd",
    "javascript:alert(1)",
])
def test_non_http_schemes_are_rejected(url):
    with pytest.raises(UnsafeURLError):
        check_url(url)


@pytest.mark.parametrize("url", [
    "https://8.8.8.8:8443",
    "http://8.8.8.8:22",
    "http://8.8.8.8:5432",
])
def test_other_ports_are_rejected(url):
    with pytest.raises(UnsafeURLError):
        check_url(url)


def test_invalid_port_is_rejected():
    with pytest.raises(UnsafeURLError):
        check_url("http://8.8.8.8:abc")


def test_credentials_are_rejected():
    with pytest.raises(UnsafeURLError):
        check_url("https://user:password@8.8.8.8")


def test_url_without_host_is_rejected():
    with pytest.raises(UnsafeURLError):
        check_url("https://")


def test_domain_with_one_internal_ip_is_rejected(monkeypatch):
    # Fake DNS result: one public IP and one internal IP
    monkeypatch.setattr(url_guard, "resolve_host", lambda host: ["93.184.215.14", "10.0.0.5"])
    with pytest.raises(UnsafeURLError):
        check_url("https://mixed.example")


# ACCEPTED URLs
# ///////////////////////////
def test_public_ip_is_accepted():
    target = check_url("https://8.8.8.8")
    assert target.scheme == "https"
    assert target.host == "8.8.8.8"
    assert target.port == 443
    assert target.ips == ["8.8.8.8"]


def test_default_port_for_http():
    target = check_url("http://8.8.8.8")
    assert target.port == 80


def test_public_domain_is_accepted(monkeypatch):
    # Fake DNS result: no network needed
    monkeypatch.setattr(url_guard, "resolve_host", lambda host: ["93.184.215.14"])
    target = check_url("https://example.com/page")
    assert target.host == "example.com"
    assert target.ips == ["93.184.215.14"]


# IP check
@pytest.mark.parametrize("ip, expected", [
    ("8.8.8.8", True),
    ("2606:4700:4700::1111", True),
    ("127.0.0.1", False),
    ("10.1.2.3", False),
    ("169.254.169.254", False),
    ("::1", False),
    ("::ffff:10.0.0.1", False),
    ("224.0.0.1", False),
])
def test_is_public_ip(ip, expected):
    assert is_public_ip(ip) is expected