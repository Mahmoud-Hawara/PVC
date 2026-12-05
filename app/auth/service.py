"""The auth rules: log in, refresh tokens, log out, forgot and reset password,
and the rate-limit helpers they share (request_attempts)."""

import math
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import ColumnElement, select, update
from sqlalchemy.orm import Session

from app.auth.models import AttemptAction, PasswordResetToken, RefreshToken, RequestAttempt
from app.auth.schemas import TokenResponse
from app.core.config import get_settings
from app.core.email import Email
from app.core.security import (
    create_access_token,
    hash_password,
    hash_refresh_token,
    new_refresh_token,
    verify_password,
)
from app.users.models import User


class InvalidCredentials(Exception):
    """Wrong email/password, deactivated user, or a bad refresh token."""


class TooManyAttempts(Exception):
    """A rate limit was hit. `retry_after_seconds` says when the next try is allowed."""

    def __init__(self, retry_after_seconds: int):
        self.retry_after_seconds = retry_after_seconds


class InvalidResetToken(Exception):
    """The reset link is wrong, already used, or expired."""


# --- Rate limits: shared by login, forgot / reset / change password ---


def recent_attempts(
    db: Session,
    action: AttemptAction,
    since: datetime,
    limit: int,
    *conditions: ColumnElement[bool],
) -> list[datetime]:
    """Times of the newest tries of this action after `since` (at most `limit`), newest first.

    `conditions` say whose tries to count, e.g. RequestAttempt.ip_address == "1.2.3.4".
    """
    return list(
        db.scalars(
            select(RequestAttempt.created_at)
            .where(RequestAttempt.action == action, RequestAttempt.created_at > since, *conditions)
            .order_by(RequestAttempt.created_at.desc())
            .limit(limit)
        )
    )


def seconds_until_allowed(
    attempt_times: list[datetime], limit: int, window_minutes: int, now: datetime
) -> int:
    """0 if fewer than `limit` tries, else seconds until the oldest one leaves the window."""
    if len(attempt_times) < limit:
        return 0
    allowed_at = attempt_times[-1] + timedelta(minutes=window_minutes)
    return max(1, math.ceil((allowed_at - now).total_seconds()))


def record_attempt(
    db: Session, action: AttemptAction, email: str, ip_address: str | None, now: datetime
) -> None:
    db.add(RequestAttempt(action=action, email=email, ip_address=ip_address, created_at=now))


def log_out_everywhere(db: Session, user_id: uuid.UUID, now: datetime) -> None:
    """Close every open session of this user. Their access tokens stop working right away."""
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )


# --- Login ---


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
    minutes = settings.login_block_minutes
    window_start = now - timedelta(minutes=minutes)

    since = window_start
    if user is not None and user.last_login_at is not None and user.last_login_at > since:
        since = user.last_login_at
    email_and_ip_failures = recent_attempts(
        db,
        AttemptAction.LOGIN,
        since,
        settings.login_max_failures,
        RequestAttempt.email == email,
        RequestAttempt.ip_address == ip_address,
    )
    ip_failures = recent_attempts(
        db,
        AttemptAction.LOGIN,
        window_start,
        settings.login_max_failures_per_ip,
        RequestAttempt.ip_address == ip_address,
    )
    return max(
        seconds_until_allowed(email_and_ip_failures, settings.login_max_failures, minutes, now),
        seconds_until_allowed(ip_failures, settings.login_max_failures_per_ip, minutes, now),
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
        record_attempt(db, AttemptAction.LOGIN, email, ip_address, now)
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


# --- Forgot / reset password ---

DAY_MINUTES = 24 * 60
HOUR_MINUTES = 60


def forgot_password(db: Session, email: str, ip_address: str | None) -> Email | None:
    """Make a reset link for this email. Returns the email to send, or None to send nothing.

    The endpoint answers the same whatever happens here, so nobody can learn which emails
    have accounts. Limits:
    - this IP: at most `forgot_password_max_per_ip` (20) requests per day -> TooManyAttempts
    - this email address: at most `forgot_password_max_per_email` (3) emails per hour.
      Over that we quietly send nothing (a 429 here would reveal that the email exists).
    """
    settings = get_settings()
    now = datetime.now(UTC)
    email = email.strip().lower()

    ip_requests = recent_attempts(
        db,
        AttemptAction.FORGOT_PASSWORD,
        now - timedelta(minutes=DAY_MINUTES),
        settings.forgot_password_max_per_ip,
        RequestAttempt.ip_address == ip_address,
    )
    retry_after = seconds_until_allowed(
        ip_requests, settings.forgot_password_max_per_ip, DAY_MINUTES, now
    )
    if retry_after:
        raise TooManyAttempts(retry_after)

    email_requests = recent_attempts(
        db,
        AttemptAction.FORGOT_PASSWORD,
        now - timedelta(minutes=HOUR_MINUTES),
        settings.forgot_password_max_per_email,
        RequestAttempt.email == email,
    )
    record_attempt(db, AttemptAction.FORGOT_PASSWORD, email, ip_address, now)

    user = db.scalar(select(User).where(User.email == email))
    if (
        len(email_requests) >= settings.forgot_password_max_per_email
        or user is None
        or not user.is_active
    ):
        db.commit()
        return None

    raw_token = new_refresh_token()  # same kind of long random string
    db.add(
        PasswordResetToken(
            user_id=user.id,
            token_hash=hash_refresh_token(raw_token),
            expires_at=now + timedelta(minutes=settings.password_reset_minutes),
        )
    )
    db.commit()

    link = f"{settings.frontend_url}/reset-password?token={raw_token}"
    return Email(
        to=user.email,
        subject="Reset your PVC password",
        body=(
            f"Hi {user.first_name},\n\n"
            f"Someone asked to reset your password. Open this link within "
            f"{settings.password_reset_minutes} minutes to choose a new one:\n\n{link}\n\n"
            "If it wasn't you, ignore this email. Your password stays the same."
        ),
    )


def reset_password(db: Session, raw_token: str, new_password: str, ip_address: str | None) -> None:
    """Set a new password with a reset link, then log the user out of every device.

    Limit (same rule as change password): at most `reset_password_max_failures` (5) wrong
    links within `reset_password_block_minutes` (15). Checked before the link. A wrong link
    doesn't tell us who the user is, so wrong tries are counted per IP address.
    """
    settings = get_settings()
    now = datetime.now(UTC)
    minutes = settings.reset_password_block_minutes

    failures = recent_attempts(
        db,
        AttemptAction.RESET_PASSWORD,
        now - timedelta(minutes=minutes),
        settings.reset_password_max_failures,
        RequestAttempt.ip_address == ip_address,
    )
    retry_after = seconds_until_allowed(
        failures, settings.reset_password_max_failures, minutes, now
    )
    if retry_after:
        raise TooManyAttempts(retry_after)

    token = db.scalar(
        select(PasswordResetToken).where(
            PasswordResetToken.token_hash == hash_refresh_token(raw_token)
        )
    )
    user = db.get(User, token.user_id) if token is not None else None
    if (
        token is None
        or token.used_at is not None
        or token.expires_at <= now
        or user is None
        or not user.is_active
    ):
        # The email is empty when the link matches nobody.
        record_attempt(
            db, AttemptAction.RESET_PASSWORD, user.email if user else "", ip_address, now
        )
        db.commit()
        raise InvalidResetToken

    user.password_hash = hash_password(new_password)
    token.used_at = now  # each link works only once
    log_out_everywhere(db, user.id, now)
    db.commit()
