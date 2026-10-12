from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import RoleName, User
from app.schemas.auth import UserResponse
from app.security.rbac import require_role

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=list[UserResponse])
def list_users(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_role(RoleName.ADMIN)),
) -> list[User]:
    """ADMIN-only: lists all users. Demonstrates RBAC enforcement — every
    other role receives 403 Forbidden."""
    return db.query(User).all()
