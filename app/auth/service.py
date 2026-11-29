"""The login rules: log in, refresh tokens, log out."""

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth.models import RefreshToken
from app.auth.schemas import TokenResponse
from app.core.config import get_settings
from app.core.security import (
    create_access_token,
    hash_refresh_token,
    new_refresh_token,
    verify_password,
)
from app.users.models import User


class InvalidCredentials(Exception):
    """Wrong email/password, deactivated user, or a bad refresh token."""


def _issue_tokens(
    db: Session, user: User, remember_me: bool, session_id: uuid.UUID
) -> TokenResponse:
    settings = get_settings()
    days = settings.remember_me_days if remember_me else settings.refresh_token_days
    raw_refresh = new_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            session_id=session_id,
            token_hash=hash_refresh_token(raw_refresh),
            remember_me=remember_me,
            expires_at=datetime.now(UTC) + timedelta(days=days),
        )
    )
    return TokenResponse(
        access_token=create_access_token(user.id, session_id), refresh_token=raw_refresh
    )


def login(db: Session, email: str, password: str, remember_me: bool) -> TokenResponse:
    user = db.scalar(select(User).where(User.email == email.strip().lower()))
    password_ok = verify_password(password, user.password_hash if user else None)
    # A deactivated user is treated exactly like a user that doesn't exist.
    if user is None or not password_ok or not user.is_active:
        raise InvalidCredentials

    user.last_login_at = datetime.now(UTC)
    tokens = _issue_tokens(db, user, remember_me, session_id=uuid.uuid4())  # a new session
    db.commit()
    return tokens


def refresh(db: Session, raw_refresh_token: str) -> TokenResponse:
    now = datetime.now(UTC)
    token = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(raw_refresh_token))
    )
    if token is None or token.revoked_at is not None or token.expires_at <= now:
        raise InvalidCredentials

    if token.used_at is not None:
        # This token was already used once. Only a copy could be used again, so someone
        # stole it: cancel ALL of this user's sessions (the thief's and the real user's).
        db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == token.user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        db.commit()
        raise InvalidCredentials

    user = db.get(User, token.user_id)
    if user is None or not user.is_active:
        raise InvalidCredentials

    token.used_at = now  # rotation: each refresh token works only once
    tokens = _issue_tokens(db, user, token.remember_me, session_id=token.session_id)
    db.commit()
    return tokens


def logout(db: Session, raw_refresh_token: str) -> None:
    """Close the whole session, so its access tokens stop working right away too."""
    token = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(raw_refresh_token))
    )
    if token is not None:
        db.execute(
            update(RefreshToken)
            .where(RefreshToken.session_id == token.session_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )
        db.commit()
