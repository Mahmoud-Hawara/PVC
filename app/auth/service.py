"""The login rules: log in, refresh tokens, log out."""

import math
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth.models import LoginAttempt, RefreshToken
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


class TooManyAttempts(Exception):
    """Too many wrong logins for this email recently."""

    def __init__(self, retry_after_seconds: int):
        self.retry_after_seconds = retry_after_seconds


def _seconds_left(failure_times: list[datetime], limit: int, now: datetime) -> int:
    """0 if fewer than `limit` failures, else seconds until the oldest one leaves the window."""
    if len(failure_times) < limit:
        return 0
    unblocked_at = failure_times[-1] + timedelta(minutes=get_settings().login_block_minutes)
    return max(1, math.ceil((unblocked_at - now).total_seconds()))


def _seconds_until_unblocked(
    db: Session, email: str, ip_address: str | None, user: User | None, now: datetime
) -> int:
    """0 if this login may be tried, otherwise how many seconds until it may.

    Two rules, both within the last N minutes:
    1. This email from this IP: at most `login_max_failures` (5) wrong tries. Only failures
       after the last successful login count, because logging in proves it's the real person.
       Using email + IP means someone elsewhere can't lock a user out on purpose.
    2. This IP, any emails: at most `login_max_failures_per_ip` (50), to stop mass guessing.
    """
    settings = get_settings()
    window_start = now - timedelta(minutes=settings.login_block_minutes)

    since = window_start
    if user is not None and user.last_login_at is not None and user.last_login_at > since:
        since = user.last_login_at
    email_and_ip_failures = db.scalars(
        select(LoginAttempt.created_at)
        .where(
            LoginAttempt.email == email,
            LoginAttempt.ip_address == ip_address,
            LoginAttempt.created_at > since,
        )
        .order_by(LoginAttempt.created_at.desc())
        .limit(settings.login_max_failures)
    ).all()

    ip_failures = db.scalars(
        select(LoginAttempt.created_at)
        .where(LoginAttempt.ip_address == ip_address, LoginAttempt.created_at > window_start)
        .order_by(LoginAttempt.created_at.desc())
        .limit(settings.login_max_failures_per_ip)
    ).all()

    return max(
        _seconds_left(list(email_and_ip_failures), settings.login_max_failures, now),
        _seconds_left(list(ip_failures), settings.login_max_failures_per_ip, now),
    )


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


def login(
    db: Session, email: str, password: str, remember_me: bool, ip_address: str | None = None
) -> TokenResponse:
    now = datetime.now(UTC)
    email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))

    # Brute-force protection: checked BEFORE the password, so guessing is useless while
    # blocked. Same rule for emails that don't exist, so this reveals nothing.
    retry_after = _seconds_until_unblocked(db, email, ip_address, user, now)
    if retry_after:
        raise TooManyAttempts(retry_after)

    password_ok = verify_password(password, user.password_hash if user else None)
    # A deactivated user is treated exactly like a user that doesn't exist.
    if user is None or not password_ok or not user.is_active:
        db.add(LoginAttempt(email=email, ip_address=ip_address, created_at=now))
        db.commit()
        raise InvalidCredentials

    user.last_login_at = now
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
        # This token was already swapped once, so it can't be used again.
        # TODO (decided to handle later): reuse can mean the token was stolen. Then we should
        # cancel ALL of this user's sessions, but only after adding a short grace window
        # (~10 seconds) so two tabs refreshing at the same moment don't log the user out.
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
