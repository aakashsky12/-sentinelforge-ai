"""Signed, server-tracked JWT sessions. No secrets or token strings are persisted."""
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from app.core.config import settings

bearer_scheme = HTTPBearer(auto_error=False)

class TokenType(str, Enum):
    ACCESS = "access"
    REFRESH = "refresh"

def _create_token(subject: str, role: str, token_type: TokenType, expires: datetime,
                  session_id: uuid.UUID, token_id: uuid.UUID | None = None) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({
        "sub": subject, "role": role, "type": token_type.value,
        "iat": now, "exp": expires, "jti": str(token_id or uuid.uuid4()), "sid": str(session_id),
    }, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

def create_access_token(user_id: str, role: str, session_id: uuid.UUID) -> str:
    return _create_token(user_id, role, TokenType.ACCESS,
        datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES), session_id)

def create_refresh_token(user_id: str, role: str, session_id: uuid.UUID, token_id: uuid.UUID, expires: datetime) -> str:
    if expires.tzinfo is None: expires = expires.replace(tzinfo=timezone.utc)
    return _create_token(user_id, role, TokenType.REFRESH, expires, session_id, token_id)

def decode_token(token: str, expected_type: TokenType) -> dict:
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "Could not validate credentials", headers={"WWW-Authenticate": "Bearer"})
    try:
        if len(token)>4096: raise ValueError("Token too large")
        payload=jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM],
                           options={"require":["sub","sid","jti","iat","exp","type"]})
        if payload.get("type") != expected_type.value:
            raise ValueError("Token type")
        for claim in ("sub","sid","jti"):
            uuid.UUID(payload[claim])
    except (jwt.InvalidTokenError, ValueError, TypeError, AttributeError, KeyError):
        raise unauthorized from None
    return payload

def get_token_payload(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)) -> dict:
    if credentials is None:
        raise HTTPException(401, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})
    return decode_token(credentials.credentials,TokenType.ACCESS)
