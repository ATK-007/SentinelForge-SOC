"""Authentication service: password hashing, JWT tokens, session management.

Implements secure authentication for SentinelForge:
- bcrypt password hashing
- short-lived JWT access tokens
- refresh token rotation
- session revocation
- role-based access control (RBAC)

All secrets are loaded from environment variables (never hardcoded).
"""

from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID, uuid4

import bcrypt
from jose import JWTError, jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings, Settings
from app.core.database import get_db
from app.models.base import User, Role, AuditLog

settings = get_settings()

_MAX_PASSWORD_LENGTH = 72  # bcrypt limit


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain password against a bcrypt hash."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"), hashed_password.encode("utf-8")
        )
    except (ValueError, TypeError):
        return False


def get_password_hash(password: str) -> str:
    """Hash a plain password using bcrypt.

    bcrypt has a 72-byte input limit; passwords longer than that are
    truncated before hashing.
    """
    if len(password.encode("utf-8")) > _MAX_PASSWORD_LENGTH:
        password = password.encode("utf-8")[:_MAX_PASSWORD_LENGTH].decode(
            "utf-8", errors="ignore"
        )
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    return hashed.decode("utf-8")


def create_access_token(
    subject: str,
    user_id: UUID,
    roles: list[str],
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Create a short-lived JWT access token.

    The token contains the user id, username (subject), and roles.
    """
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(
            minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES
        )

    to_encode = {
        "sub": subject,
        "user_id": str(user_id),
        "roles": roles,
        "exp": expire,
        "type": "access",
        "jti": str(uuid4()),
    }
    encoded_jwt = jwt.encode(
        to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM
    )
    return encoded_jwt


def create_refresh_token(
    subject: str,
    user_id: UUID,
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Create a refresh token (longer-lived than access token)."""
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRE_DAYS
        )

    to_encode = {
        "sub": subject,
        "user_id": str(user_id),
        "exp": expire,
        "type": "refresh",
        "jti": str(uuid4()),
    }
    encoded_jwt = jwt.encode(
        to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM
    )
    return encoded_jwt


def decode_token(token: str) -> Optional[dict]:
    """Decode and validate a JWT token. Returns payload or None if invalid."""
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
        return payload
    except JWTError:
        return None


async def authenticate_user(
    db: AsyncSession, username: str, password: str
) -> Optional[User]:
    """Authenticate a user by username and password.

    Returns the User object if credentials are valid, None otherwise.
    """
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    if not user:
        return None
    if not user.is_active:
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


async def get_user_roles(db: AsyncSession, user: User) -> list[str]:
    """Return the list of role names for a user."""
    result = await db.execute(
        select(Role.name).join(User.roles).where(User.id == user.id)
    )
    return [row[0] for row in result.all()]


async def log_audit_event(
    db: AsyncSession,
    *,
    user_id: Optional[UUID],
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    details: Optional[dict] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> None:
    """Write an immutable audit log entry."""
    entry = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details or {},
        ip_address=ip_address,
        user_agent=user_agent,
    )
    db.add(entry)
    await db.commit()
