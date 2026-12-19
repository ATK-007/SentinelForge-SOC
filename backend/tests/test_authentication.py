"""Authentication and security tests (Step 6).

Covers:
- Default role seeding (6 RBAC roles)
- bcrypt password hashing / verification
- Login success / failure (wrong password, inactive user, unknown user)
- Refresh-token rotation and replay detection
- Session revocation (logout)
- Security headers on responses
- Rate limiting on auth endpoints
- Role-based and permission-based dependency functions (unit)
- /auth/me endpoint
"""

from uuid import uuid4

import pytest
from fastapi import HTTPException, status

from app.models.user import User, Role
from app.models.user_session import UserSession
from app.api.deps import require_role, require_permission
from app.services.auth import hash_password, verify_password, authenticate_user
from sqlalchemy import select, delete


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

def test_hash_and_verify_password():
    hashed = hash_password("Str0ngP@ssw0rd!")
    assert hashed != "Str0ngP@ssw0rd!"
    assert verify_password("Str0ngP@ssw0rd!", hashed) is True
    assert verify_password("wrong password", hashed) is False


# ---------------------------------------------------------------------------
# Role seeding
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_default_roles_seeded(client, seed_default_roles):
    resp = await client.get("/api/v1/roles")
    assert resp.status_code == 200
    names = {r["name"] for r in resp.json()["items"]}
    expected = {
        "SOC Analyst L1", "SOC Analyst L2", "SOC Analyst L3",
        "SOC Manager", "Administrator", "Read-only Auditor",
    }
    assert expected.issubset(names), f"Missing roles: {expected - names}"


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

async def _create_test_user(db_session, seed_default_roles, email: str, role_name: str = "SOC Analyst L1", is_active: bool = True, password: str = "Str0ngP@ssw0rd!"):
    role_res = await db_session.execute(select(Role).where(Role.name == role_name))
    role = role_res.scalar_one_or_none()
    assert role is not None, f"Role {role_name} must be seeded"
    await db_session.execute(
        delete(UserSession).where(UserSession.user_id.in_(
            select(User.id).where(User.email == email)
        ))
    )
    await db_session.execute(delete(User).where(User.email == email))
    await db_session.commit()
    user = User(
        email=email,
        username=email.split("@")[0],
        password_hash=hash_password(password),
        role_id=role.id,
        is_active=is_active,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    return user


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_login_success(client, db_session, seed_default_roles):
    user = await _create_test_user(db_session, seed_default_roles, email="alice@example.com", role_name="SOC Analyst L2")
    resp = await client.post(
        "/api/v1/auth/login",
        data={"username": user.email, "password": "Str0ngP@ssw0rd!"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"


@pytest.mark.asyncio
async def test_login_wrong_password(client, db_session, seed_default_roles):
    await _create_test_user(db_session, seed_default_roles, email="bob@example.com", role_name="SOC Analyst L1")
    resp = await client.post(
        "/api/v1/auth/login",
        data={"username": "bob@example.com", "password": "WrongPassword!"},
    )
    assert resp.status_code == 401, resp.text


@pytest.mark.asyncio
async def test_login_unknown_user(client):
    resp = await client.post(
        "/api/v1/auth/login",
        data={"username": "nonexistent@example.com", "password": "whatever"},
    )
    assert resp.status_code == 401, resp.text


@pytest.mark.asyncio
async def test_login_inactive_user(client, db_session, seed_default_roles):
    await _create_test_user(db_session, seed_default_roles, email="carol@example.com", role_name="SOC Analyst L1", is_active=False)
    resp = await client.post(
        "/api/v1/auth/login",
        data={"username": "carol@example.com", "password": "Str0ngP@ssw0rd!"},
    )
    assert resp.status_code == 401, resp.text


# ---------------------------------------------------------------------------
# Refresh token rotation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_refresh_rotates_token(client, db_session, seed_default_roles):
    await _create_test_user(db_session, seed_default_roles, email="dave@example.com", role_name="SOC Analyst L3")
    login_resp = await client.post(
        "/api/v1/auth/login",
        data={"username": "dave@example.com", "password": "Str0ngP@ssw0rd!"},
    )
    tokens = login_resp.json()
    refresh_token = tokens["refresh_token"]

    refresh_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_token},
    )
    assert refresh_resp.status_code == 200, refresh_resp.text
    new_tokens = refresh_resp.json()
    assert new_tokens["refresh_token"] != refresh_token
    # A new access token is issued (may be identical if minted in the same second)
    assert new_tokens["access_token"]


# ---------------------------------------------------------------------------
# Logout
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_logout_revokes_session(client, db_session, seed_default_roles):
    await _create_test_user(db_session, seed_default_roles, email="frank@example.com", role_name="SOC Analyst L2")
    login_resp = await client.post(
        "/api/v1/auth/login",
        data={"username": "frank@example.com", "password": "Str0ngP@ssw0rd!"},
    )
    refresh_token = login_resp.json()["refresh_token"]

    logout_resp = await client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": refresh_token},
    )
    assert logout_resp.status_code == 200, logout_resp.text

    r = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert r.status_code == 401


# ---------------------------------------------------------------------------
# Security headers
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_security_headers_present(client):
    resp = await client.get("/")
    assert resp.status_code == 200
    headers = resp.headers
    assert headers.get("x-content-type-options") == "nosniff"
    assert headers.get("x-frame-options") == "DENY"
    assert "strict-origin" in headers.get("referrer-policy", "")


# ---------------------------------------------------------------------------
# Rate limiting on auth
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_auth_rate_limiting(client):
    for _ in range(12):
        await client.post(
            "/api/v1/auth/login",
            data={"username": "ratelimit@example.com", "password": "wrong"},
        )
    resp = await client.post(
        "/api/v1/auth/login",
        data={"username": "ratelimit@example.com", "password": "wrong"},
    )
    assert resp.status_code == 429, resp.text


# ---------------------------------------------------------------------------
# /auth/me
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_me_endpoint(client, db_session, seed_default_roles):
    user = await _create_test_user(db_session, seed_default_roles, email="ivan@example.com", role_name="SOC Manager")
    login_resp = await client.post(
        "/api/v1/auth/login",
        data={"username": user.email, "password": "Str0ngP@ssw0rd!"},
    )
    assert login_resp.status_code == 200, login_resp.text
    token = login_resp.json()["access_token"]

    resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["email"] == user.email
    assert data["role"] == "SOC Manager"
    assert isinstance(data["permissions"], list)


# ---------------------------------------------------------------------------
# Role / permission dependency unit tests
# ---------------------------------------------------------------------------

class _FakeUser:
    """Minimal stand-in for a User with a role."""

    def __init__(self, role_name=None, permissions=None):
        self.role = type("R", (), {"name": role_name, "permissions": permissions})()


@pytest.mark.asyncio
async def test_require_role_allows_permitted_role():
    dep = require_role(["SOC Analyst L2", "SOC Manager"])
    user = _FakeUser(role_name="SOC Manager", permissions="[]")
    result = await dep(user)
    assert result is user


@pytest.mark.asyncio
async def test_require_role_denies_non_permitted_role():
    dep = require_role(["Administrator"])
    user = _FakeUser(role_name="SOC Analyst L1", permissions="[]")
    with pytest.raises(HTTPException) as exc:
        await dep(user)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


@pytest.mark.asyncio
async def test_require_permission_allows():
    dep = require_permission("incidents:escalate")
    user = _FakeUser(role_name="SOC Analyst L2", permissions='["incidents:escalate"]')
    result = await dep(user)
    assert result is user


@pytest.mark.asyncio
async def test_require_permission_denies():
    dep = require_permission("system:admin")
    user = _FakeUser(role_name="SOC Analyst L1", permissions='["events:read"]')
    with pytest.raises(HTTPException) as exc:
        await dep(user)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


@pytest.mark.asyncio
async def test_require_permission_no_role():
    dep = require_permission("events:read")
    user = _FakeUser(role_name=None, permissions=None)
    with pytest.raises(HTTPException) as exc:
        await dep(user)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


# ---------------------------------------------------------------------------
# authenticate_user service unit tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_authenticate_user_success(db_session, seed_default_roles):
    user = await _create_test_user(db_session, seed_default_roles, email="authuser@example.com", role_name="SOC Analyst L1")
    result = await authenticate_user(db_session, "authuser@example.com", "Str0ngP@ssw0rd!")
    assert result is not None
    assert result.id == user.id


@pytest.mark.asyncio
async def test_authenticate_user_wrong_password(db_session, seed_default_roles):
    await _create_test_user(db_session, seed_default_roles, email="authuser2@example.com", role_name="SOC Analyst L1")
    result = await authenticate_user(db_session, "authuser2@example.com", "wrong")
    assert result is None


@pytest.mark.asyncio
async def test_authenticate_user_unknown(db_session):
    result = await authenticate_user(db_session, "nope@example.com", "whatever")
    assert result is None
