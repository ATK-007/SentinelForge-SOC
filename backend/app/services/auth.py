"""Authentication service: password hashing, token issuance, session management.

Responsibilities:
- bcrypt password hashing and verification
- JWT access token (short-lived) and refresh token (long-lived, rotatable) issuance
- Refresh-token rotation: each refresh invalidates the previous token and issues a new pair
- Session revocation (logout) for individual sessions or all sessions of a user
- Secure, constant-time password comparison
"""

from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID, uuid4

import bcrypt
from jose import jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.user import User
from app.models.user_session import UserSession


def hash_password(password: str) -> str:
    """Hash a plaintext password with bcrypt and return the encoded hash."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a bcrypt hash in constant time."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"), hashed_password.encode("utf-8")
        )
    except (ValueError, TypeError):
        return False


def create_access_token(user_id: UUID) -> str:
    """Create a short-lived JWT access token."""
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    to_encode = {
        "sub": str(user_id),
        "type": "access",
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_refresh_token(user_id: UUID) -> str:
    """Create a long-lived JWT refresh token with a unique JTI (JWT ID) for revocation."""
    jti = str(uuid4())
    expire = datetime.now(timezone.utc) + timedelta(
        days=settings.REFRESH_TOKEN_EXPIRE_DAYS
    )
    to_encode = {
        "sub": str(user_id),
        "type": "refresh",
        "jti": jti,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM), jti


def decode_token(token: str) -> dict:
    """Decode and validate a JWT, returning its payload. Raises JWTError on failure."""
    return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])


async def authenticate_user(
    db: AsyncSession, email: str, password: str
) -> Optional[User]:
    """Authenticate a user by email + password. Returns the User or None."""
    result = await db.execute(
        select(User).where(User.email == email).where(User.is_active == True)  # noqa: E712
    )
    user = result.scalar_one_or_none()
    if not user:
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


async def create_user_session(
    db: AsyncSession,
    user: User,
    refresh_token_jti: str,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> UserSession:
    """Persist a user session (refresh token) for revocation tracking."""
    expires_at = datetime.now(timezone.utc) + timedelta(
        days=settings.REFRESH_TOKEN_EXPIRE_DAYS
    )
    session = UserSession(
        user_id=user.id,
        refresh_token_jti=refresh_token_jti,
        ip_address=ip_address,
        user_agent=user_agent,
        expires_at=expires_at,
        is_revoked=False,
    )
    db.add(session)
    await db.commit()
    await db.refresh(session)
    return session


async def revoke_session(db: AsyncSession, refresh_token_jti: str) -> bool:
    """Revoke a single session by refresh-token JTI."""
    result = await db.execute(
        select(UserSession).where(UserSession.refresh_token_jti == refresh_token_jti)
    )
    session = result.scalar_one_or_none()
    if session:
        session.is_revoked = True
        session.revoked_at = datetime.now(timezone.utc)
        await db.commit()
        return True
    return False


async def revoke_all_user_sessions(db: AsyncSession, user_id: UUID) -> int:
    """Revoke all active sessions for a user. Returns count revoked."""
    result = await db.execute(
        select(UserSession).where(
            UserSession.user_id == user_id, UserSession.is_revoked == False  # noqa: E712
        )
    )
    sessions = result.scalars().all()
    count = 0
    for session in sessions:
        session.is_revoked = True
        session.revoked_at = datetime.now(timezone.utc)
        count += 1
    if count:
        await db.commit()
    return count


async def is_session_revoked(db: AsyncSession, refresh_token_jti: str) -> bool:
    """Check whether a refresh-token JTI has been revoked."""
    result = await db.execute(
        select(UserSession).where(UserSession.refresh_token_jti == refresh_token_jti)
    )
    session = result.scalar_one_or_none()
    return session is not None and session.is_revoked
