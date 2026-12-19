import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit
import httpx
from app.core.config import settings
from app.core.url_guard import SafeTarget, check_url


# Error and result
class FetchError(Exception):
    pass


@dataclass
class FetchResult:
    url: str
    status_code: int
    headers: httpx.Headers
    body: bytes
    redirects: list[str] = field(default_factory=list)


# Public function
def safe_fetch(
    url: str,
    follow_redirects: bool = True,
    extra_headers: dict[str, str] | None = None,
) -> FetchResult:
    redirects = []

    with httpx.Client(timeout=settings.HTTP_TIMEOUT_SECONDS, follow_redirects=False) as client:
        while True:
            target = check_url(url)
            status_code, headers, body = fetch_once(client, url, target, extra_headers)

            location = headers.get("location")
            is_redirect = status_code in (301, 302, 303, 307, 308) and location

            if not follow_redirects or not is_redirect:
                return FetchResult(
                    url=url,
                    status_code=status_code,
                    headers=headers,
                    body=body,
                    redirects=redirects,
                )

            if len(redirects) >= settings.MAX_REDIRECTS:
                raise FetchError(f"Too many redirects (more than {settings.MAX_REDIRECTS}).")

            url = urljoin(url, location)
            redirects.append(url)


# One request to the verified IP
def fetch_once(
    client: httpx.Client,
    url: str,
    target: SafeTarget,
    extra_headers: dict[str, str] | None,
) -> tuple[int, httpx.Headers, bytes]:
    parts = urlsplit(url)
    ip_url = urlunsplit((
        target.scheme,
        format_netloc(target.ips[0], target.port),
        parts.path or "/",
        parts.query,
        "",
    ))

    headers = {
        "Host": format_host_header(target),
        "User-Agent": settings.USER_AGENT,
        **(extra_headers or {}),
    }
    extensions = {"sni_hostname": target.host} if target.scheme == "https" else {}

    try:
        with client.stream("GET", ip_url, headers=headers, extensions=extensions) as response:
            body = read_limited(response)
            return response.status_code, response.headers, body
    except httpx.TimeoutException:
        raise FetchError(f"{target.host} did not respond in time.")
    except httpx.ConnectError as error:
        raise FetchError(f"Could not connect to {target.host}: {error}")
    except httpx.HTTPError as error:
        raise FetchError(f"Request to {target.host} failed: {error}")


# Helpers
def read_limited(response: httpx.Response) -> bytes:
    body = b""
    for chunk in response.iter_bytes():
        body += chunk
        if len(body) >= settings.MAX_RESPONSE_BYTES:
            return body[: settings.MAX_RESPONSE_BYTES]
    return body


def format_netloc(ip: str, port: int) -> str:
    if isinstance(ipaddress.ip_address(ip), ipaddress.IPv6Address):
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def format_host_header(target: SafeTarget) -> str:
    default_port = 443 if target.scheme == "https" else 80
    if target.port == default_port:
        return target.host
    return f"{target.host}:{target.port}"