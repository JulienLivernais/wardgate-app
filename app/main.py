from fastapi import FastAPI

from app.routers import scans


app = FastAPI(
    title="WardGate",
    description="Web security checker for DNS, TLS, HTTPS, headers, cookies and CORS.",
    version="0.1.0",
)

app.include_router(scans.router)


@app.get("/health")
def app_is_running():
    return {"status": "ok"}

