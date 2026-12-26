import re
import httpx
from app.schemas.scan import CheckResult, CheckStatus, ScanStep


# Main function

def check_headers(headers: httpx.Headers) -> list[CheckResult]:
    return [
        check_csp(headers),
        check_clickjacking(headers),
        check_content_type_options(headers),
        check_referrer_policy(headers),
        check_permissions_policy(headers),
        check_server_info(headers),
    ]


# Helper: Builds a CheckResult
def result(check_id: str, status: CheckStatus, message: str, value: str | None = None) -> CheckResult:
    return CheckResult(
        id=check_id,
        step=ScanStep.HEADERS,
        status=status,
        value=value,
        message=message,
    )


# Content-Security-Policy: Checks script sources allowed by the page (XSS protection)
def check_csp(headers: httpx.Headers) -> CheckResult:
    csp = headers.get("content-security-policy")

    if csp is None:
        if headers.get("content-security-policy-report-only"):
            return result("csp", CheckStatus.WARNING, "CSP is only in report-only mode: nothing is blocked.")
        return result("csp", CheckStatus.FAIL, "Content-Security-Policy header is missing.")

    if "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        return result("csp", CheckStatus.WARNING, "CSP allows 'unsafe-inline' or 'unsafe-eval'.", csp)

    return result("csp", CheckStatus.PASS, "Content-Security-Policy is set.", csp)


# Clickjacking: Checks the page cannot be framed by another site
def check_clickjacking(headers: httpx.Headers) -> CheckResult:
    csp = headers.get("content-security-policy", "")
    if "frame-ancestors" in csp:
        return result("clickjacking", CheckStatus.PASS, "Protected by CSP frame-ancestors.", csp)

    x_frame = headers.get("x-frame-options")
    if x_frame is None:
        return result("clickjacking", CheckStatus.FAIL, "No X-Frame-Options or CSP frame-ancestors.")

    if x_frame.strip().upper() in ("DENY", "SAMEORIGIN"):
        return result("clickjacking", CheckStatus.PASS, "X-Frame-Options is set.", x_frame)

    return result("clickjacking", CheckStatus.WARNING, "X-Frame-Options has an invalid value.", x_frame)


# X-Content-Type-Options: Checks the browser cannot guess file types
def check_content_type_options(headers: httpx.Headers) -> CheckResult:
    value = headers.get("x-content-type-options")

    if value is None:
        return result("x_content_type_options", CheckStatus.FAIL, "X-Content-Type-Options header is missing.")

    if value.strip().lower() == "nosniff":
        return result("x_content_type_options", CheckStatus.PASS, "X-Content-Type-Options is set to nosniff.", value)

    return result("x_content_type_options", CheckStatus.WARNING, "X-Content-Type-Options should be nosniff.", value)


# Referrer-Policy: Checks what URL is sent to other sites
def check_referrer_policy(headers: httpx.Headers) -> CheckResult:
    value = headers.get("referrer-policy")

    if value is None:
        return result("referrer_policy", CheckStatus.FAIL, "Referrer-Policy header is missing.")

    policy = value.split(",")[-1].strip().lower()
    if policy == "unsafe-url":
        return result("referrer_policy", CheckStatus.WARNING, "unsafe-url sends the full URL to every site.", value)

    return result("referrer_policy", CheckStatus.PASS, "Referrer-Policy is set.", value)


# Permissions-Policy: Checks access to camera, microphone, location is limited
def check_permissions_policy(headers: httpx.Headers) -> CheckResult:
    value = headers.get("permissions-policy")

    if value is None:
        return result("permissions_policy", CheckStatus.FAIL, "Permissions-Policy header is missing.")

    return result("permissions_policy", CheckStatus.PASS, "Permissions-Policy is set.", value)


# Server information: Checks the server does not reveal its technology or version
def check_server_info(headers: httpx.Headers) -> CheckResult:
    server = headers.get("server")
    powered_by = headers.get("x-powered-by")

    if powered_by:
        return result("server_info", CheckStatus.WARNING, "X-Powered-By reveals the technology used.", powered_by)

    if server and re.search(r"\d", server):
        return result("server_info", CheckStatus.WARNING, "Server header reveals a version number.", server)

    return result("server_info", CheckStatus.PASS, "No version information disclosed.", server)