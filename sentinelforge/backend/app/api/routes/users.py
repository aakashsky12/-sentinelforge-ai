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


from pydantic import BaseModel
import uuid
from fastapi import HTTPException
from app.models.user import Role
from app.audit.service import record_audit_event


class UserRoleInput(BaseModel):
    role: RoleName


@router.patch("/{user_id}/role", response_model=UserResponse)
def change_role(user_id: uuid.UUID, body: UserRoleInput, db: Session = Depends(get_db),
                admin: User = Depends(require_role(RoleName.ADMIN))):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    if user.id == admin.id:
        raise HTTPException(400, "Cannot change your own administrative role")
    role = db.query(Role).filter_by(name=body.role.value).one()
    old = user.role.name
    user.role_id = role.id
    record_audit_event(db, user_id=admin.id, action="user.role", entity_type="user", entity_id=user.id,
                       metadata={"from": old, "to":body.role.value})
    db.commit()
    db.refresh(user)
    return user
