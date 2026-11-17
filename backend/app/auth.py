
"""
auth.py — Password hashing and JWT token management.

Uses:
  - passlib[bcrypt] for password hashing
  - python-jose for JWT creation and verification
"""

import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

import aiosqlite
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext

from app.config import settings
from app.database import get_db

logger = logging.getLogger(__name__)

# Password hashing configuration
pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
)

# Login endpoint used by FastAPI's OAuth2 documentation
oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/api/auth/login"
)


def hash_password(plain: str) -> str:
    """
    Hash a password using bcrypt.
    bcrypt supports passwords up to 72 UTF-8 bytes.
    """
    if not isinstance(plain, str) or not plain:
        raise ValueError("Password must not be empty.")

    password_bytes = plain.encode("utf-8")

    if len(password_bytes) > 72:
        raise ValueError(
            "Password is too long for bcrypt. "
            "Maximum supported length is 72 UTF-8 bytes."
        )

    return pwd_context.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    """
    Verify a password against its stored hash.
    Return False if the password or hash is invalid.
    """
    if not isinstance(plain, str) or not isinstance(hashed, str):
        return False

    if not plain or not hashed:
        return False

    if len(plain.encode("utf-8")) > 72:
        return False

    try:
        return pwd_context.verify(plain, hashed)
    except Exception:
        logger.exception("Password verification failed")
        return False


def create_access_token(
    data: dict,
    expires_delta: Optional[timedelta] = None,
) -> str:
    """
    Create a signed JWT token.
    The data normally contains the username in the 'sub' field.
    """
    to_encode = data.copy()

    expire = datetime.now(timezone.utc) + (
        expires_delta
        or timedelta(
            minutes=settings.access_token_expire_minutes
        )
    )

    to_encode.update({"exp": expire})

    return jwt.encode(
        to_encode,
        settings.secret_key,
        algorithm=settings.algorithm,
    )


async def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: aiosqlite.Connection = Depends(get_db),
) -> dict:
    """
    Validate the Bearer token and return the user from the database.
    Raise HTTP 401 if the token is invalid or the user does not exist.
    """

    credentials_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.algorithm],
        )

        username = payload.get("sub")

        if not isinstance(username, str) or not username:
            raise credentials_exc

    except JWTError:
        raise credentials_exc

    async with db.execute(
        "SELECT id, username, role FROM users WHERE username = ?",
        (username,),
    ) as cur:
        row = await cur.fetchone()

    if row is None:
        raise credentials_exc

    return dict(row)