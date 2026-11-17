"""
routers/auth.py — Authentication endpoints.
"""
import logging
from datetime import timedelta
from fastapi import APIRouter, Depends, HTTPException, status
import aiosqlite

from app.auth import verify_password, create_access_token, get_current_user
from app.database import get_db
from app.models import LoginRequest, TokenResponse
from app.config import settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/auth", tags=["auth"])

_LOGIN_FAILED_DETAIL = "Incorrect username or password"


@router.post("/login", response_model=TokenResponse)
async def login(
    body: LoginRequest,
    db: aiosqlite.Connection = Depends(get_db),
):
    """
    Authenticate an administrator and return a JWT access token.

    The token must be included as a Bearer token in subsequent requests
    to protected endpoints.
    """
    username = body.username.strip()
    try:
        async with db.execute(
            "SELECT id, username, hashed_pw FROM users WHERE username = ?",
            (username,),
        ) as cur:
            row = await cur.fetchone()

        if row is None or not verify_password(body.password, row["hashed_pw"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=_LOGIN_FAILED_DETAIL,
            )

        # Record last login
        await db.execute(
            "UPDATE users SET last_login = datetime('now') WHERE username = ?",
            (username,),
        )
        await db.commit()

        token = create_access_token(
            data={"sub": username},
            expires_delta=timedelta(minutes=settings.access_token_expire_minutes),
        )
        return TokenResponse(access_token=token, username=username)
    except HTTPException:
        raise
    except Exception:
        logger.exception("Login failed due to an internal error")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Login temporarily unavailable",
        )


@router.get("/me")
async def get_me(current_user: dict = Depends(get_current_user)):
    """Return the currently authenticated user's profile."""
    return {
        "username": current_user["username"],
        "role": current_user["role"],
    }


@router.post("/logout")
async def logout(current_user: dict = Depends(get_current_user)):
    """
    Logout endpoint. JWT tokens are stateless, so the client simply
    discards the token. For a more robust logout, implement a token
    blocklist (future scope).
    """
    return {"message": "Logged out successfully"}
