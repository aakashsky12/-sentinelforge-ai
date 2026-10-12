"""
Central application configuration.

All configurable values are read from environment variables (see .env.example).
Never hardcode secrets here — this file only defines *how* config is loaded,
not the actual secret values.
"""
from functools import lru_cache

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

    # --- JWT / Auth ---
    JWT_SECRET_KEY: str = "CHANGE_ME_IN_PRODUCTION"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # --- Security ---
    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    ACCOUNT_LOCKOUT_MINUTES: int = 15

    # --- Rate limiting ---
    RATE_LIMIT_PER_MINUTE: int = 60


@lru_cache
def get_settings() -> Settings:
    """Cached settings instance — avoids re-parsing env vars on every import."""
    return Settings()


settings = get_settings()
