from datetime import datetime, timezone
from app.checks.headers import check_headers
from app.core.http_client import safe_fetch
from app.schemas.scan import ScanReport
from app.checks.https import check_https


# Main function: runs a full scan and builds the report
def run_scan(url: str) -> ScanReport:
    response = safe_fetch(url)

    checks = []
    checks.extend(check_https(response))
    checks.extend(check_headers(response.headers))

    return ScanReport(
        url=url,
        scanned_at=datetime.now(timezone.utc),
        checks=checks,
    )

# Runs a full scan and builds the report (JSON)
def run_scan(url: str) -> ScanReport:
    response = safe_fetch(url)

    checks = []
    checks.extend(check_https(response))
    checks.extend(check_headers(response.headers))

    return ScanReport(
        url=url,
        scanned_at=datetime.now(timezone.utc),
        checks=checks,
    )

