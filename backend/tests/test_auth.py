"""
tests/test_auth.py — Tests for authentication endpoints.
"""
import pytest
from app.database import ensure_admin_user


@pytest.mark.asyncio
async def test_login_success(client, db):
    resp = await client.post(
        "/api/auth/login",
        json={"username": "testadmin", "password": "testpassword123"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"
    assert data["username"] == "testadmin"


@pytest.mark.asyncio
async def test_default_dev_credentials_succeed(client, db):
    created = await ensure_admin_user("admin", "changeme")
    assert created is True

    resp = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "changeme"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["token_type"] == "bearer"
    assert data["username"] == "admin"
    assert isinstance(data["access_token"], str)
    assert data["access_token"]


@pytest.mark.asyncio
async def test_login_wrong_password(client, db):
    resp = await client.post(
        "/api/auth/login",
        json={"username": "testadmin", "password": "wrongpassword"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Incorrect username or password"


@pytest.mark.asyncio
async def test_login_unknown_user(client, db):
    resp = await client.post(
        "/api/auth/login",
        json={"username": "nobody", "password": "password123"},
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "Incorrect username or password"


@pytest.mark.asyncio
async def test_login_missing_fields(client, db):
    resp = await client.post("/api/auth/login", json={})
    assert resp.status_code == 422

    resp = await client.post("/api/auth/login", json={"username": "admin"})
    assert resp.status_code == 422

    resp = await client.post("/api/auth/login", json={"password": "changeme"})
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_protected_endpoint_requires_auth(client, db):
    resp = await client.get("/api/dashboard/stats")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_me_endpoint(auth_client):
    resp = await auth_client.get("/api/auth/me")
    assert resp.status_code == 200
    data = resp.json()
    assert data["username"] == "testadmin"
    assert data["role"] == "admin"


@pytest.mark.asyncio
async def test_token_from_login_is_accepted(client, db):
    login_resp = await client.post(
        "/api/auth/login",
        json={"username": "testadmin", "password": "testpassword123"},
    )
    token = login_resp.json()["access_token"]
    resp = await client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["username"] == "testadmin"


@pytest.mark.asyncio
async def test_logout_with_token(auth_client):
    resp = await auth_client.post("/api/auth/logout")
    assert resp.status_code == 200
    assert "Logged out" in resp.json()["message"]


@pytest.mark.asyncio
async def test_logout_without_token(client, db):
    resp = await client.post("/api/auth/logout")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_invalid_token(client, db):
    client.headers["Authorization"] = "Bearer invalid.token.here"
    resp = await client.get("/api/dashboard/stats")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_admin_seed_is_not_duplicated(db):
    first = await ensure_admin_user("admin", "changeme")
    second = await ensure_admin_user("admin", "changeme")
    assert first is True
    assert second is False

    async with db.execute(
        "SELECT COUNT(*) AS n FROM users WHERE username = ?", ("admin",)
    ) as cur:
        row = await cur.fetchone()
    assert row["n"] == 1


@pytest.mark.asyncio
async def test_existing_admin_password_is_not_reset(client, db):
    await ensure_admin_user("admin", "changeme")
    await ensure_admin_user("admin", "a-different-password")

    still_original = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "changeme"},
    )
    changed = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "a-different-password"},
    )
    assert still_original.status_code == 200
    assert changed.status_code == 401
