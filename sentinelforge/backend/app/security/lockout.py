"""Brute-force protection: locks an account for a cooldown period after too
many consecutive failed login attempts. Kept separate from the login route
so the policy can be unit-tested in isolation."""
from datetime import datetime, timedelta, timezone

from app.core.config import settings
from app.models.user import User


def is_locked(user: User) -> bool:
    if user.locked_until is None:
        return False
    locked_until = user.locked_until
    # SQLite does not persist tzinfo; normalize to UTC-aware before comparing
    # so this works identically against SQLite (dev/tests) and Postgres (prod).
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return locked_until > datetime.now(timezone.utc)


def register_failed_attempt(user: User) -> None:
    if user.locked_until is not None and not is_locked(user):
        user.failed_login_attempts = 0
        user.locked_until = None
    user.failed_login_attempts += 1
    if user.failed_login_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
        user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCOUNT_LOCKOUT_MINUTES)


def register_successful_login(user: User) -> None:
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = datetime.now(timezone.utc)
