WardGate (In progress)
----------

WardGate is a FastAPI service that checks the security of a web application.
From a URL, it returns a JSON report with a status for each check and prioritized fixes.

WHAT IT CHECKS
----------
1. DNS
2. TLS
3. HTTPS
4. Security headers
5. Cookies
6. CORS

ARCHITECTURE
----------
1. Request validation
- The URL must be a valid http or https URL (Pydantic)

2. URL guard: is the address public?
- Only http and https, ports 80 and 443
- No username or password in the URL
- The domain is resolved to its IP addresses (DNS)
- Every IP must be public
- Protects the server against SSRF (server-side request forgery)

3. Safe fetch
- WardGate connects to the verified IP, not to the domain again
- Every redirect goes through the URL guard again (5 redirects max)
- Limits on response time (5 s) and response size (64 KB)

4. Checks

5. Report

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
