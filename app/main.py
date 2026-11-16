from fastapi import FastAPI

app = FastAPI(
    title="WardGate",
    description="Web security checker for DNS, TLS, HTTPS, headers, cookies and CORS.",
    version="1.0.0"
)



