"""
tests/conftest.py — Shared pytest fixtures.
"""
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
import aiosqlite
import os
import sys

# Add backend root to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Use a separate database for tests. Set env vars BEFORE importing the app.
TEST_DB = "test_waf.db"
os.environ["DATABASE_URL"] = TEST_DB
os.environ["SECRET_KEY"] = "test_secret_key_for_testing_only"
os.environ["ADMIN_USERNAME"] = "testadmin"
os.environ["ADMIN_PASSWORD"] = "testpassword123"
os.environ["ENVIRONMENT"] = "development"

from app.main import app
from app.database import init_db, DB_PATH


@pytest_asyncio.fixture(scope="function")
async def db():
    """Fresh database for each test."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    await init_db()

    async with aiosqlite.connect(DB_PATH) as conn:
        conn.row_factory = aiosqlite.Row
        yield conn

    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)


@pytest_asyncio.fixture(scope="function")
async def client(db):
    """HTTP test client with a running app."""
    async with AsyncClient(
        transport=ASGITransport(app=app, lifespan="off"),
        base_url="http://test",
    ) as c:
        yield c


@pytest_asyncio.fixture(scope="function")
async def auth_client(client):
    """Authenticated test client — logs in as testadmin first."""
    resp = await client.post(
        "/api/auth/login",
        json={"username": "testadmin", "password": "testpassword123"},
    )
    assert resp.status_code == 200, f"Login failed: {resp.text}"
    token = resp.json()["access_token"]
    client.headers.update({"Authorization": f"Bearer {token}"})
    return client
