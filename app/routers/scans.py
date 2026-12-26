from fastapi import APIRouter, HTTPException
from app.core.http_client import FetchError
from app.core.url_guard import UnsafeURLError
from app.schemas.scan import ScanReport, ScanRequest
from app.services.scanner import run_scan


router = APIRouter(prefix="/scans", tags=["scans"])


# Scans a URL and returns the report
@router.post("", response_model=ScanReport)
def create_scan(request: ScanRequest):
    try:
        return run_scan(str(request.url))
    except UnsafeURLError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except FetchError as error:
        raise HTTPException(status_code=502, detail=str(error))