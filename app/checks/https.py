import re
from urllib.parse import urljoin, urlsplit, urlunsplit
from app.core.http_client import FetchError, FetchResult, safe_fetch
from app.core.url_guard import UnsafeURLError
from app.schemas.scan import CheckResult, CheckStatus, ScanStep


SIX_MONTHS_SECONDS = 15_552_000


# Main function: runs all HTTPS checks
def check_https(response: FetchResult) -> list[CheckResult]:
    return [
        check_https_available(response),
        check_https_redirect(response.url),
        check_hsts(response),
    ]


# Builds a CheckResult for the HTTPS step
def result(check_id: str, status: CheckStatus, message: str, value: str | None = None) -> CheckResult:
    return CheckResult(
        id=check_id,
        step=ScanStep.HTTPS,
        status=status,
        value=value,
        message=message,
    )


# Checks the site is served over HTTPS
def check_https_available(response: FetchResult) -> CheckResult:
    if urlsplit(response.url).scheme == "https":
        return result("https_available", CheckStatus.PASS,
                      "The site is served over HTTPS.", response.url)

    return result("https_available", CheckStatus.FAIL,
                  "The site is served over HTTP only.", response.url)


# Checks the HTTP version redirects to HTTPS
def check_https_redirect(url: str) -> CheckResult:
    parts = urlsplit(url)
    http_url = urlunsplit(("http", parts.hostname, parts.path or "/", parts.query, ""))

    try:
        http_response = safe_fetch(http_url, follow_redirects=False)
    except (FetchError, UnsafeURLError):
        return result("https_redirect", CheckStatus.NOT_APPLICABLE,
                      "Plain HTTP is not reachable: HTTPS only.")

    location = http_response.headers.get("location")
    if http_response.status_code not in (301, 302, 303, 307, 308) or not location:
        return result("https_redirect", CheckStatus.FAIL,
                      "HTTP does not redirect to HTTPS.",
                      str(http_response.status_code))

    target = urljoin(http_url, location)
    if urlsplit(target).scheme != "https":
        return result("https_redirect", CheckStatus.FAIL,
                      "HTTP redirects, but not to HTTPS.", target)

    if http_response.status_code in (301, 308):
        return result("https_redirect", CheckStatus.PASS,
                      "HTTP permanently redirects to HTTPS.", target)

    return result("https_redirect", CheckStatus.WARNING,
                  "HTTP redirects to HTTPS, but only temporarily.", target)


# Checks the browser is told to always use HTTPS
def check_hsts(response: FetchResult) -> CheckResult:
    if urlsplit(response.url).scheme != "https":
        return result("hsts", CheckStatus.NOT_APPLICABLE,
                      "HSTS only applies to HTTPS responses.")

    value = response.headers.get("strict-transport-security")
    if value is None:
        return result("hsts", CheckStatus.FAIL,
                      "Strict-Transport-Security header is missing.")

    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    if match is None:
        return result("hsts", CheckStatus.WARNING,
                      "HSTS has no valid max-age.", value)

    max_age = int(match.group(1))
    if max_age == 0:
        return result("hsts", CheckStatus.FAIL,
                      "HSTS is disabled (max-age=0).", value)

    if max_age < SIX_MONTHS_SECONDS:
        return result("hsts", CheckStatus.WARNING,
                      "HSTS max-age is shorter than 6 months.", value)

    return result("hsts", CheckStatus.PASS,
                  "HSTS is set for at least 6 months.", value)