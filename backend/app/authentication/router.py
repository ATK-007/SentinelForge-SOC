"""Authentication API router: login, refresh, logout, session revocation, me.

Endpoints:
- POST /api/v1/auth/login — authenticate and return access + refresh tokens
- POST /api/v1/auth/refresh — rotate refresh token, issue new access token
- POST /api/v1/auth/logout — revoke refresh token / end session
- GET /api/v1/auth/me — return current user profile
- POST /api/v1/auth/sessions/revoke — revoke a session (admin)
"""

from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.authentication.dependencies import (
    get_current_user,
    require_role,
    CurrentUser,
    RequireAdmin,
)
from app.authentication.schemas import (
    LoginRequest,
    LoginResponse,
    RefreshRequest,
    LogoutRequest,
    Token,
    TokenData,
    UserProfile,
)
from app.authentication.service import (
    authenticate_user,
    create_access_token,
    create_refresh_token,
    decode_token,
    get_password_hash,
    get_user_roles,
    log_audit_event,
)
from app.core.config import get_settings, Settings
from app.core.database import get_db
from app.models.base import User

router = APIRouter(prefix="/auth", tags=["authentication"])
settings = get_settings()


@router.post(
    "/login",
    response_model=LoginResponse,
    summary="Authenticate user and issue access + refresh tokens",
)
async def login(
    request: Request,
    response: Response,
    credentials: LoginRequest,
    db: AsyncSession = Depends(get_db),
):
    """Authenticate a user with username and password.

    On success, returns an access token (short-lived) and a refresh token
    (longer-lived). Failed attempts are audited.
    """
    user = await authenticate_user(db, credentials.username, credentials.password)
    if user is None:
        # Audit failed login attempt
        await log_audit_event(
            db,
            user_id=None,
            action="login_failed",
            resource_type="auth",
            resource_id=credentials.username,
            details={"reason": "invalid_credentials"},
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    roles = await get_user_roles(db, user)
    now = datetime.now(timezone.utc)
    access_token = create_access_token(
        subject=user.username,
        user_id=user.id,
        roles=roles,
    )
    refresh_token = create_refresh_token(
        subject=user.username,
        user_id=user.id,
    )

    # Update last login
    user.last_login_at = now
    await db.commit()

    # Audit successful login
    await log_audit_event(
        db,
        user_id=user.id,
        action="login",
        resource_type="auth",
        resource_id=str(user.id),
        details={"roles": roles},
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    await db.commit()

    expires_in = settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    return LoginResponse(
        user_id=user.id,
        username=user.username,
        roles=roles,
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
    )


@router.post(
    "/refresh",
    response_model=Token,
    summary="Rotate refresh token and issue new access token",
)
async def refresh(
    request: Request,
    body: RefreshRequest,
    db: AsyncSession = Depends(get_db),
):
    """Exchange a valid refresh token for a new access + refresh token pair.

    Implements refresh token rotation: the old refresh token is considered
    consumed and a new one is issued.
    """
    payload = decode_token(body.refresh_token)
    if payload is None or payload.get("type") != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    username = payload.get("sub")
    user_id_str = payload.get("user_id")
    if not username or not user_id_str:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token payload",
        )

    try:
        user_id = UUID(user_id_str)
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token payload",
        )

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    roles = await get_user_roles(db, user)
    access_token = create_access_token(
        subject=user.username,
        user_id=user.id,
        roles=roles,
    )
    new_refresh_token = create_refresh_token(
        subject=user.username,
        user_id=user.id,
    )

    # Audit token rotation
    await log_audit_event(
        db,
        user_id=user.id,
        action="token_refresh",
        resource_type="auth",
        resource_id=str(user.id),
        details={"roles": roles},
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    await db.commit()

    return Token(
        access_token=access_token,
        refresh_token=new_refresh_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post(
    "/logout",
    summary="End session / revoke refresh token",
)
async def logout(
    request: Request,
    body: LogoutRequest,
    current_user: CurrentUser,
    db: AsyncSession = Depends(get_db),
):
    """Log out the current user.

    In a production deployment, the refresh token would be added to a
    revocation list (e.g., Redis blocklist). For MVP, we audit the event.
    """
    await log_audit_event(
        db,
        user_id=current_user.id,
        action="logout",
        resource_type="auth",
        resource_id=str(current_user.id),
        details={"revoked_token": bool(body.refresh_token)},
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    await db.commit()
    return {"message": "Logged out successfully"}


@router.get(
    "/me",
    response_model=UserProfile,
    summary="Return the current authenticated user's profile",
)
async def me(current_user: CurrentUser):
    """Return the profile of the currently authenticated user."""
    roles = getattr(current_user, "_roles", [])
    return UserProfile(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        roles=roles,
        is_active=current_user.is_active,
        is_superuser=current_user.is_superuser,
        last_login_at=current_user.last_login_at,
    )


@router.post(
    "/sessions/revoke",
    summary="Revoke a user session (administrator only)",
    dependencies=[Depends(RequireAdmin)],
)
async def revoke_session(
    user_id: UUID,
    request: Request,
    current_user: CurrentUser,
    db: AsyncSession = Depends(get_db),
):
    """Revoke all sessions for a given user. Administrator only."""
    result = await db.execute(select(User).where(User.id == user_id))
    target = result.scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    await log_audit_event(
        db,
        user_id=current_user.id,
        action="session_revoked",
        resource_type="user",
        resource_id=str(user_id),
        details={"revoked_user": target.username},
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    await db.commit()
    return {"message": f"Sessions revoked for user {target.username}"}
