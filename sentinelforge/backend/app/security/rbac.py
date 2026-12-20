"""
RBAC enforcement.

`get_current_user` resolves the JWT into a live User row (so a deactivated
account is rejected even with a still-valid token). `require_role(...)` is a
dependency factory used on routes to restrict access to specific roles.
"""
import uuid
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import AuthSession, RoleName, User
from app.security.jwt import get_token_payload


def get_current_user(
    payload: dict = Depends(get_token_payload),
    db: Session = Depends(get_db),
) -> User:
    user_id = payload.get("sub")
    try:
        user = db.get(User, uuid.UUID(user_id))
    except (ValueError, TypeError, AttributeError):
        user = None

    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")
    # Session rows are required even for access tokens. Pre-upgrade, expired
    # and logged-out tokens cannot be used.
    session = db.query(AuthSession).filter(AuthSession.id == uuid.UUID(payload["sid"]), AuthSession.user_id == user.id,
        AuthSession.revoked_at.is_(None), AuthSession.expires_at > datetime.now(timezone.utc)).first()
    if session is None:
        raise HTTPException(401, "Session expired or revoked")
    return user


def require_role(*allowed_roles: RoleName):
    """Usage: `current_user: User = Depends(require_role(RoleName.ADMIN))`"""

    def dependency(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role.name not in {r.value for r in allowed_roles}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action",
            )
        return current_user

    return dependency
