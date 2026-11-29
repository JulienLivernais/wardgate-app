from datetime import datetime
from enum import Enum
from pydantic import BaseModel, Field, HttpUrl


# Enums
class CheckStatus(str, Enum):
    PASS = "pass"
    WARNING = "warning"
    FAIL = "fail"
    NOT_APPLICABLE = "not_applicable"


class ScanStep(str, Enum):
    DNS = "dns"
    TLS = "tls"
    HTTPS = "https"
    HEADERS = "headers"
    COOKIES = "cookies"
    CORS = "cors"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# Request
class ScanRequest(BaseModel):
    url: HttpUrl


# Response parts
class CheckResult(BaseModel):
    id: str
    step: ScanStep
    status: CheckStatus
    value: str | None = None
    message: str


class Recommendation(BaseModel):
    check_id: str
    severity: Severity
    risk: str
    fix: str


# Response
class ScanReport(BaseModel):
    url: str
    scanned_at: datetime
    checks: list[CheckResult]
    recommendations: list[Recommendation] = Field(default_factory=list)