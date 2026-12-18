"""Authentication dependencies: current user, RBAC, token validation.

Provides FastAPI dependencies:
- get_current_user: extracts and validates JWT access token
- require_role: enforces that the user has one of the required roles
- require_permission: placeholder for permission-based checks
"""

from typing import Annotated, Callable, List
from uuid import UUID

from fastapi import Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.authentication.service import (
    decode_token,
    get_user_roles,
    log_audit_event,
)
from app.core.database import get_db
from app.models.base import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


async def get_current_user(
    request: Request,
    token: str = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Extract and validate the current authenticated user from the JWT access token.

    Raises 401 if the token is missing, expired, or invalid.
    Raises 403 if the user is inactive.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    payload = decode_token(token)
    if payload is None:
        raise credentials_exception

    if payload.get("type") != "access":
        raise credentials_exception

    username: str = payload.get("sub")
    user_id_str: str = payload.get("user_id")
    if username is None or user_id_str is None:
        raise credentials_exception

    try:
        user_id = UUID(user_id_str)
    except (ValueError, AttributeError):
        raise credentials_exception

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise credentials_exception
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive",
        )

    # Attach roles to the user object for downstream RBAC checks
    user._roles = await get_user_roles(db, user)  # type: ignore[attr-defined]
    user._token_payload = payload  # type: ignore[attr-defined]

    # Audit successful authenticated request
    await log_audit_event(
        db,
        user_id=user.id,
        action="api_request",
        resource_type=request.url.path,
        details={"method": request.method, "token_type": "access"},
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )

    return user


def require_role(allowed_roles: List[str]) -> Callable:
    """Return a dependency that requires the user to have one of the given roles.

    Example:
        router.get("/admin", dependencies=[Depends(require_role(["Administrator"]))])
    """

    async def role_checker(
        current_user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        user_roles = getattr(current_user, "_roles", [])
        if not any(role in user_roles for role in allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Insufficient privileges. Required one of: {allowed_roles}, "
                    f"user has: {user_roles}"
                ),
            )
        return current_user

    return role_checker


def require_permission(permission: str) -> Callable:
    """Return a dependency that requires the user to have a specific permission.

    Checks the user's roles for the permission in their permissions list.
    """

    async def permission_checker(
        current_user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        user_roles = getattr(current_user, "_roles", [])
        # Load role permissions dynamically would require a DB query;
        # here we use a simple role-name mapping for MVP.
        role_permissions = {
            "SOC Analyst L1": {"view_incidents", "view_alerts", "view_events"},
            "SOC Analyst L2": {
                "view_incidents", "view_alerts", "view_events",
                "assign_incidents", "escalate_incidents",
            },
            "SOC Analyst L3": {
                "view_incidents", "view_alerts", "view_events",
                "assign_incidents", "escalate_incidents", "approve_containment",
            },
            "SOC Manager": {
                "view_incidents", "view_alerts", "view_events",
                "assign_incidents", "escalate_incidents", "approve_containment",
                "manage_users_limited",
            },
            "Administrator": {
                "view_incidents", "view_alerts", "view_events",
                "assign_incidents", "escalate_incidents", "approve_containment",
                "manage_users", "manage_system", "view_audit_logs",
            },
            "Read-only Auditor": {
                "view_incidents", "view_alerts", "view_events", "view_audit_logs",
            },
        }
        user_permissions: set[str] = set()
        for role in user_roles:
            user_permissions.update(role_permissions.get(role, set()))
        if permission not in user_permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Missing permission: {permission}. User roles: {user_roles}"
                ),
            )
        return current_user

    return permission_checker


# Convenience dependencies for common role checks
CurrentUser = Annotated[User, Depends(get_current_user)]
RequireL1 = require_role(["SOC Analyst L1", "SOC Analyst L2", "SOC Analyst L3", "SOC Manager", "Administrator"])
RequireL2 = require_role(["SOC Analyst L2", "SOC Analyst L3", "SOC Manager", "Administrator"])
RequireL3 = require_role(["SOC Analyst L3", "SOC Manager", "Administrator"])
RequireManager = require_role(["SOC Manager", "Administrator"])
RequireAdmin = require_role(["Administrator"])
RequireAuditor = require_role(["Read-only Auditor", "Administrator"])
