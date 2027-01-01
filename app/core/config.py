from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    DATABASE_URL: str | None = None

    HTTP_TIMEOUT_SECONDS: float = 5.0
    DNS_TIMEOUT_SECONDS: float = 3.0
    MAX_REDIRECTS: int = 5  # redirects followed
    MAX_RESPONSE_BYTES: int = 65_536  # bytes read
    USER_AGENT: str = "WardGate/0.1 (+https://github.com/JulienLivernais/wardgate-app)"  # identity

    FRONTEND_URL: str = "http://localhost:5173"

settings = Settings()

