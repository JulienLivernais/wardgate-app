WardGate (In progress)
----------

[![CI](https://github.com/JulienLivernais/wardgate-app/actions/workflows/ci.yml/badge.svg)](https://github.com/JulienLivernais/wardgate-app/actions/workflows/ci.yml)

WardGate is a FastAPI service that checks the security of a web application.
From a URL, it returns a JSON report with a status for each check and prioritized fixes.

DEPLOYMENT
----------
Deployed on Railway.
API docs: https://wardgate-app-production.up.railway.app/docs

WHAT IT CHECKS
----------
1. DNS: checks/dns.py (coming)

2. TLS: checks/tls.py (coming)

3. HTTPS: checks/https.py
- https_available: the site is served over HTTPS
- https_redirect: HTTP redirects to HTTPS
- hsts: the browser is told to always use HTTPS

4. Security headers: checks/headers.py
- csp: script sources allowed by the page (XSS protection)
- clickjacking: the page cannot be framed by another site
- x_content_type_options: the browser cannot guess file types
- referrer_policy: what URL is sent to other sites
- permissions_policy: access to camera, microphone, location is limited
- server_info: the server does not reveal its technology or version

5. Cookies: checks/cookies.py (coming)

6. CORS: checks/cors.py (coming)

ARCHITECTURE
----------
1. Request validation
- The URL must be a valid http or https URL (Pydantic)

2. URL guard: is the address public?
- Only http and https, ports 80 and 443
- No username or password in the URL
- The domain is resolved to its IP addresses (DNS)
- Every IP must be public
- Protects the server against SSRF (ServerSideRequestForgery)

3. Safe fetch
- WardGate connects to the verified IP, not to the domain again
- Every redirect goes through the URL guard again (5 redirects max)
- Limits on response time (5s) and response size (64KB)

4. Checks
- Each check analyses one step of the request journey
- Status: pass, warning, fail or not applicable

5. Report
- JSON report with the scanned URL, the scan date and all check results

STACK
----------
* Python
* FastAPI
* Pydantic
* httpx
* dnspython
* cryptography
* PostgreSQL
* SQLAlchemy
* Alembic
* Pytest
* Docker

SETUP IN LOCAL
----------
1. Clone the repository: git clone https://github.com/JulienLivernais/wardgate-app
2. Navigate to the project: cd wardgate-app
3. Create a virtual environment and activate it
4. Install dependencies: pip install -r requirements.txt
5. Copy .env.example to .env and fill in the values
6. Start the server: uvicorn app.main:app --reload
7. Open API docs: http://localhost:8000/docs
