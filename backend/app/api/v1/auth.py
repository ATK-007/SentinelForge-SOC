"""Authentication API routes (login, refresh, logout, me).

Implements secure authentication:
- bcrypt password verification
- Short-lived access tokens + long-lived rotatable refresh tokens
- Refresh-token rotation (old token revoked on each refresh)
- Session revocation (logout single / all sessions)
- Audit logging for login, refresh, logout
"""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from jose import JWTError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db_session, get_current_user
from app.models.user import User
from app.schemas.base import Token, TokenData
from app.services.auth import (
    authenticate_user,
    create_access_token,
    create_refresh_token,
    decode_token,
    create_user_session,
    revoke_session,
    revoke_all_user_sessions,
    is_session_revoked,
)

router = APIRouter(prefix="/auth", tags=["auth"])


def _audit(request: Request, action: str, detail: str = "") -> None:
    """Best-effort audit log marker attached to request state."""
    request.state.last_auth_action = action
    request.state.last_auth_detail = detail


@router.post("/login", response_model=Token, summary="Login and receive access + refresh tokens")
async def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: AsyncSession = Depends(get_db_session),
):
    # The OAuth2 "username" field carries the email address.
    email = form_data.username
    password = form_data.password
    user = await authenticate_user(db, email, password)
    if not user:
        _audit(request, "login_failed", email)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
        )

    access_token = create_access_token(user.id)
    refresh_token, jti = create_refresh_token(user.id)

    # Persist session for revocation tracking
    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    await create_user_session(db, user, jti, ip_address=ip, user_agent=ua)

    _audit(request, "login_success", str(user.id))
    return Token(access_token=access_token, refresh_token=refresh_token)


@router.post(
    "/refresh",
    response_model=Token,
    summary="Refresh access token using refresh token (rotates refresh token)",
)
async def refresh(
    request: Request,
    token_data: TokenData,
    db: AsyncSession = Depends(get_db_session),
):
    try:
        payload = decode_token(token_data.refresh_token)
        if payload.get("type") != "refresh":
            raise JWTError("not a refresh token")
        user_id = payload.get("sub")
        jti = payload.get("jti")
    except JWTError:
        _audit(request, "refresh_failed", "invalid_token")
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

    try:
        uid = UUID(user_id)
    except (ValueError, AttributeError):
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    result = await db.execute(select(User).where(User.id == uid))
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        _audit(request, "refresh_failed", "user_inactive")
        raise HTTPException(status_code=401, detail="User not found or inactive")

    # Replay detection: if the refresh token was already revoked, someone is
    # reusing a token. Revoke all sessions for this user as a precaution.
    if await is_session_revoked(db, jti):
        await revoke_all_user_sessions(db, uid)
        _audit(request, "refresh_replay_detected", str(user.id))
        raise HTTPException(
            status_code=401, detail="Token reuse detected. All sessions revoked."
        )

    # Rotate: revoke the current refresh token and issue a new pair.
    await revoke_session(db, jti)

    access_token = create_access_token(user.id)
    new_refresh_token, new_jti = create_refresh_token(user.id)

    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    await create_user_session(db, user, new_jti, ip_address=ip, user_agent=ua)

    _audit(request, "refresh_success", str(user.id))
    return Token(access_token=access_token, refresh_token=new_refresh_token)


@router.post("/logout", summary="Logout (revoke current session)")
async def logout(
    request: Request,
    token_data: TokenData,
    db: AsyncSession = Depends(get_db_session),
):
    try:
        payload = decode_token(token_data.refresh_token)
        jti = payload.get("jti")
    except JWTError:
        jti = None
    if jti:
        await revoke_session(db, jti)
    _audit(request, "logout", str(token_data.user_id) if token_data.user_id else "unknown")
    return {"detail": "Logged out"}


@router.post(
    "/logout-all",
    summary="Logout all sessions (revoke every refresh token for the user)",
)
async def logout_all(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db_session),
):
    count = await revoke_all_user_sessions(db, current_user.id)
    return {"detail": f"Revoked {count} session(s)"}


@router.get("/me", summary="Get current authenticated user")
async def me(current_user: User = Depends(get_current_user)):
    role_name = getattr(current_user.role, "name", None) if current_user.role else None
    permissions = []
    if current_user.role and current_user.role.permissions:
        import json

        try:
            permissions = json.loads(current_user.role.permissions)
        except (json.JSONDecodeError, TypeError):
            permissions = []
    return {
        "id": str(current_user.id),
        "email": current_user.email,
        "username": current_user.username,
        "full_name": current_user.full_name,
        "role": role_name,
        "permissions": permissions,
        "is_active": current_user.is_active,
        "is_superuser": current_user.is_superuser,
        "last_login": current_user.last_login.isoformat() if current_user.last_login else None,
    }
