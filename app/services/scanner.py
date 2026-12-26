from datetime import datetime, timezone
from app.checks.headers import check_headers
from app.core.http_client import safe_fetch
from app.schemas.scan import ScanReport

# Runs a full scan and builds the report (JSON)
def run_scan(url: str) -> ScanReport:
    response = safe_fetch(url)

    checks = []
    checks.extend(check_headers(response.headers))

    return ScanReport(
        url=url,
        scanned_at=datetime.now(timezone.utc),
        checks=checks,
    )

