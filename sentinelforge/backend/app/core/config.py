"""
Central application configuration.

All configurable values are read from environment variables (see .env.example).
Never hardcode secrets here — this file only defines *how* config is loaded,
not the actual secret values.
"""
from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # --- App ---
    APP_NAME: str = "SentinelForge AI"
    ENVIRONMENT: str = "development"  # development | staging | production
    DEBUG: bool = False

    # --- Database ---
    # Defaults to a local SQLite file so the project runs with zero external
    # dependencies out of the box. Production MUST set DATABASE_URL to Postgres,
    # e.g. postgresql+psycopg2://sentinel:password@localhost:5432/sentinelforge
    DATABASE_URL: str = "sqlite:///./sentinelforge.db"

    # --- Redis / Celery (used from Phase 3 onward) ---
    REDIS_URL: str = "redis://localhost:6379/0"

    # --- OSV vulnerability intelligence (optional operator network settings) ---
    OSV_HTTPS_PROXY: str | None = None
    OSV_CA_BUNDLE: str | None = None

    # --- JWT / Auth ---
    JWT_SECRET_KEY: str = "CHANGE_ME_IN_PRODUCTION"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # --- Security ---
    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    ACCOUNT_LOCKOUT_MINUTES: int = 15

    @model_validator(mode="after")
    def validate_security(self):
        if self.ENVIRONMENT not in {"development", "staging", "production"}:
            raise ValueError("Invalid environment")
        if self.ENVIRONMENT != "development" and (len(self.JWT_SECRET_KEY) < 32 or self.JWT_SECRET_KEY.startswith("CHANGE_ME")):
            raise ValueError("Set a strong JWT_SECRET_KEY outside development")
        return self

    # --- Rate limiting ---
    RATE_LIMIT_PER_MINUTE: int = 60


@lru_cache
def get_settings() -> Settings:
    """Cached settings instance — avoids re-parsing env vars on every import."""
    return Settings()


settings = get_settings()
