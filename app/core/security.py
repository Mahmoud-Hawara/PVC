"""Passwords and login tokens.

- Passwords: we never store them, only an Argon2 hash (slow on purpose, so guessing is hard).
- Access token: a JWT signed with JWT_SECRET_KEY. Short-lived; checked without the database.
- Refresh token: a long random string. We store only its SHA-256 hash in the database.
"""

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from pwdlib import PasswordHash

from app.core.config import get_settings

_password_hash = PasswordHash.recommended()  # Argon2id with safe default settings
_JWT_ALGORITHM = "HS256"

# Used when the email doesn't exist, so a wrong email takes as long as a wrong password.
# Otherwise a hacker could tell which emails exist by timing the response.
_DUMMY_HASH = _password_hash.hash("dummy-password-for-timing")


def hash_password(password: str) -> str:
    """Turn a plain password into a hash that is safe to store."""
    return _password_hash.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """True if the password matches the hash. Pass None when there is no user."""
    if password_hash is None:
        _password_hash.verify(password, _DUMMY_HASH)
        return False
    return _password_hash.verify(password, password_hash)


def create_access_token(user_id: uuid.UUID, session_id: uuid.UUID) -> str:
    """A signed JWT that says "this is user X, in session S" until it expires."""
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "sid": str(session_id),
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=_JWT_ALGORITHM)


def read_access_token(token: str) -> tuple[uuid.UUID, uuid.UUID] | None:
    """(user id, session id) inside a valid token, or None if it's fake, changed or expired."""
    try:
        payload = jwt.decode(token, get_settings().jwt_secret_key, algorithms=[_JWT_ALGORITHM])
        return uuid.UUID(payload["sub"]), uuid.UUID(payload["sid"])
    except (jwt.PyJWTError, KeyError, ValueError):
        return None


def new_refresh_token() -> str:
    """A long random string (about 43 characters) that nobody can guess."""
    return secrets.token_urlsafe(32)


def hash_refresh_token(token: str) -> str:
    """SHA-256 of a refresh token. A fast hash is fine here because the token is random."""
    return hashlib.sha256(token.encode()).hexdigest()
