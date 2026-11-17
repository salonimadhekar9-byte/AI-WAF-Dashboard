"""
init_db.py — Database initialization and admin account creation script.

Run this before starting the server for the first time (optional after the
backend began seeding a missing admin on startup):
  python init_db.py

The admin username and password are read from environment variables
or the .env file. Never hardcode real credentials here.
"""
import asyncio
import sys
import os

# Allow running from the backend/ directory
sys.path.insert(0, os.path.dirname(__file__))

from app.database import init_db
from app.config import settings


async def create_admin() -> None:
    """Create tables and the default admin user if one doesn't already exist."""
    await init_db()

    username = settings.admin_username.strip()

    if settings.admin_password == "changeme" or len(settings.admin_password) < 8:
        print(
            "\nWARNING: You are using the default or a very short password.\n"
            "   Set ADMIN_PASSWORD in your .env file before production use.\n"
        )

    print("Database is ready.")
    print(f"Admin username: {username}")
    print("If that account was missing, it was created. Existing passwords were not changed.")
    print("Login at: http://localhost:5173")


if __name__ == "__main__":
    asyncio.run(create_admin())
