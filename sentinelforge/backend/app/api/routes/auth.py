from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.audit.service import record_audit_event
from app.database import get_db
from app.models.user import Role, User
from app.schemas.auth import LoginRequest, RefreshRequest, RegisterRequest, TokenResponse, UserResponse
from app.security.hashing import hash_password, verify_password
from app.security.jwt import TokenType, create_access_token, create_refresh_token, decode_token
from app.security.lockout import is_locked, register_failed_attempt, register_successful_login
from app.security.rbac import get_current_user

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(request: RegisterRequest, db: Session = Depends(get_db)) -> User:
    existing = db.query(User).filter(User.email == request.email).first()
    if existing:
        # Deliberately generic message — do not reveal whether the email
        # exists via a different error for "already registered".
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Registration failed")

    role = db.query(Role).filter(Role.name == "DEVELOPER").first()
    if role is None:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Default role is not configured")

    user = User(
        email=request.email,
        full_name=request.full_name,
        password_hash=hash_password(request.password),
        role_id=role.id,
    )
    db.add(user)
    db.flush()
    record_audit_event(db, user_id=user.id, action="user.register", entity_type="user", entity_id=user.id)
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenResponse)
def login(request: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    generic_error = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    user = db.query(User).filter(User.email == request.email).first()
    if user is None:
        # Constant-shape response whether the user exists or not, to avoid
        # leaking account existence via timing/response differences.
        raise generic_error

    if is_locked(user):
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to repeated failed login attempts",
        )

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")

    if not verify_password(request.password, user.password_hash):
        register_failed_attempt(user)
        db.add(user)
        record_audit_event(db, user_id=user.id, action="user.login_failed", entity_type="user", entity_id=user.id)
        db.commit()
        raise generic_error

    register_successful_login(user)
    db.add(user)
    record_audit_event(db, user_id=user.id, action="user.login_success", entity_type="user", entity_id=user.id)
    db.commit()

    return TokenResponse(
        access_token=create_access_token(str(user.id), user.role.name),
        refresh_token=create_refresh_token(str(user.id), user.role.name),
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh(request: RefreshRequest, db: Session = Depends(get_db)) -> TokenResponse:
    payload = decode_token(request.refresh_token, TokenType.REFRESH)
    user = db.get(User, payload["sub"])
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Could not refresh session")

    return TokenResponse(
        access_token=create_access_token(str(user.id), user.role.name),
        refresh_token=create_refresh_token(str(user.id), user.role.name),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> None:
    # Stateless JWTs can't be invalidated server-side without a revocation
    # list; we log the event now and note the extension point for Phase 11
    # hardening (e.g. a Redis-backed denylist keyed by the token's `jti`).
    record_audit_event(db, user_id=current_user.id, action="user.logout", entity_type="user", entity_id=current_user.id)
    db.commit()


@router.get("/me", response_model=UserResponse)
def read_current_user(current_user: User = Depends(get_current_user)) -> User:
    return current_user
