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
