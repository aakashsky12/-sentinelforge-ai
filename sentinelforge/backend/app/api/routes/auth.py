"""Security-hardened account and session endpoints."""
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit.service import record_audit_event
from app.core.config import settings
from app.database import get_db
from app.models.user import AuthSession, Role, User
from app.schemas.auth import LoginRequest, RefreshRequest, RegisterRequest, TokenResponse, UserResponse
from app.security.hashing import hash_password, verify_password
from app.security.jwt import TokenType, create_access_token, create_refresh_token, decode_token, get_token_payload
from app.security.lockout import is_locked, register_failed_attempt, register_successful_login
from app.security.rate_limit import limit_auth
from app.security.rbac import get_current_user

router = APIRouter(prefix="/auth", tags=["auth"])
# Unknown/locked accounts have comparable Argon2 work to known-account attempts.
# It is ephemeral per process, not an account credential.
DUMMY_HASH = hash_password(secrets.token_urlsafe(32))

def normalized_email(email):
    return str(email).strip().lower()

def _issue(user, auth_session, jti):
    return TokenResponse(
        access_token=create_access_token(str(user.id), user.role.name, auth_session.id),
        refresh_token=create_refresh_token(str(user.id), user.role.name, auth_session.id, jti, auth_session.expires_at),
    )

@router.post("/register", response_model=UserResponse, status_code=201, dependencies=[Depends(limit_auth)])
def register(request: RegisterRequest, db: Session = Depends(get_db)) -> User:
    email = normalized_email(request.email)
    if db.query(User).filter(func.lower(User.email) == email).first():
        raise HTTPException(400, "Registration failed")
    role = db.query(Role).filter(Role.name == "DEVELOPER").first()
    if role is None:
        raise HTTPException(500, "Default role is not configured")
    user = User(email=email, full_name=request.full_name, password_hash=hash_password(request.password), role_id=role.id)
    try:
        db.add(user)
        db.flush()
        record_audit_event(db,user_id=user.id,action="user.register",entity_type="user",entity_id=user.id)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(400,"Registration failed") from None
    db.refresh(user)
    return user

@router.post("/login", response_model=TokenResponse, dependencies=[Depends(limit_auth)])
def login(request: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    generic_error=HTTPException(401,"Invalid email or password")
    user=db.query(User).filter(func.lower(User.email)==normalized_email(request.email)).first()
    if user is None or not user.is_active or is_locked(user):
        verify_password(request.password,DUMMY_HASH)
        # Do not store arbitrary attempted usernames/passwords.
        record_audit_event(db,user_id=user.id if user else None,action="user.login_failed",entity_type="user",entity_id=user.id if user else None)
        db.commit()
        raise generic_error
    if not verify_password(request.password,user.password_hash):
        register_failed_attempt(user)
        record_audit_event(db,user_id=user.id,action="user.login_failed",entity_type="user",entity_id=user.id)
        db.commit()
        raise generic_error
    register_successful_login(user)
    now=datetime.now(timezone.utc)
    db.query(AuthSession).filter(AuthSession.expires_at<=now).delete(synchronize_session=False)
    jti=uuid.uuid4()
    auth_session=AuthSession(user_id=user.id,refresh_jti=jti,expires_at=now+timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS))
    db.add(auth_session);db.flush()
    record_audit_event(db,user_id=user.id,action="user.login_success",entity_type="user",entity_id=user.id)
    db.commit()
    return _issue(user,auth_session,jti)

@router.post("/refresh", response_model=TokenResponse, dependencies=[Depends(limit_auth)])
def refresh(request: RefreshRequest, db: Session = Depends(get_db)) -> TokenResponse:
    claims=decode_token(request.refresh_token,TokenType.REFRESH)
    user=db.get(User,uuid.UUID(claims["sub"]))
    invalid=HTTPException(401,"Could not refresh session")
    if user is None or not user.is_active or is_locked(user):
        raise invalid
    sid=uuid.UUID(claims["sid"])
    new_jti=uuid.uuid4()
    # Compare-and-swap: two concurrent refresh attempts cannot consume the
    # same token. Do not extend the original session's absolute lifetime.
    updated=db.query(AuthSession).filter(
        AuthSession.id==sid,AuthSession.user_id==user.id,
        AuthSession.refresh_jti==uuid.UUID(claims["jti"]),
        AuthSession.revoked_at.is_(None), AuthSession.expires_at>datetime.now(timezone.utc)
    ).update({"refresh_jti":new_jti},synchronize_session=False)
    if updated != 1:
        db.rollback()
        raise invalid
    record_audit_event(db,user_id=user.id,action="user.session_refresh",entity_type="session",entity_id=sid)
    db.commit()
    session=db.get(AuthSession,sid)
    return _issue(user,session,new_jti)

@router.post("/logout", status_code=204)
def logout(current_user: User=Depends(get_current_user),claims: dict=Depends(get_token_payload),db: Session=Depends(get_db)) -> None:
    db.query(AuthSession).filter(AuthSession.id==uuid.UUID(claims["sid"]),AuthSession.user_id==current_user.id,
                                 AuthSession.revoked_at.is_(None)).update({"revoked_at":datetime.now(timezone.utc)},synchronize_session=False)
    record_audit_event(db,user_id=current_user.id,action="user.logout",entity_type="user",entity_id=current_user.id)
    db.commit()

@router.get("/me",response_model=UserResponse)
def read_current_user(current_user:User=Depends(get_current_user))->User:
    return current_user
