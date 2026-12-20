"""
Central application configuration.

All configurable values are read from environment variables (see .env.example).
Never hardcode secrets here — this file only defines *how* config is loaded,
not the actual secret values.
"""
from functools import lru_cache

from pydantic import Field, model_validator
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
    GITHUB_HTTPS_PROXY: str | None = None
    GITHUB_CA_BUNDLE: str | None = None

    # Optional hosted AI, disabled unless both values are configured.
    OPENAI_API_KEY: str | None = None
    OPENAI_MODEL: str | None = None

    # --- JWT / Auth ---
    JWT_SECRET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(30, ge=1, le=120)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(7, ge=1, le=30)

    # --- Security ---
    MAX_FAILED_LOGIN_ATTEMPTS: int = Field(5, ge=1, le=100)
    ACCOUNT_LOCKOUT_MINUTES: int = Field(15, ge=1, le=1440)

    @model_validator(mode="after")
    def validate_security(self):
        if self.ENVIRONMENT not in {"development", "staging", "production"}:
            raise ValueError("Invalid environment")
        if self.JWT_ALGORITHM not in {"HS256", "HS384", "HS512"}:
            raise ValueError("Only HMAC JWT algorithms are supported")
        minimum = {"HS256": 32, "HS384": 48, "HS512": 64}[self.JWT_ALGORITHM]
        if len(self.JWT_SECRET_KEY.encode("utf-8")) < minimum or self.JWT_SECRET_KEY.upper().startswith("CHANGE_ME"):
            raise ValueError("Set a strong random JWT_SECRET_KEY, including in development")
        return self

    # --- Rate limiting ---
    RATE_LIMIT_PER_MINUTE: int = Field(60, ge=1, le=10000)


@lru_cache
def get_settings() -> Settings:
    """Cached settings instance — avoids re-parsing env vars on every import."""
    return Settings()


settings = get_settings()
