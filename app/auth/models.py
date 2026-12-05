"""Auth tables:
- refresh_tokens: one row per refresh token
- request_attempts: tries we count for rate limits (failed logins, reset emails, ...)
- password_reset_tokens: one row per "forgot password" link

A "session" is one login on one device. All rows of a session share `session_id`.
"""

import uuid
from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    # Same for every token of one login (through all refreshes). Logout closes the session.
    session_id: Mapped[uuid.UUID] = mapped_column(index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)  # never the real token
    remember_me: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # set on refresh
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # cancelled
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


def _now() -> datetime:
    return datetime.now(UTC)


class AttemptAction(StrEnum):
    """What a row in request_attempts counts."""

    LOGIN = "login"  # a FAILED login
    FORGOT_PASSWORD = "forgot_password"  # every "forgot password" request
    RESET_PASSWORD = "reset_password"  # a WRONG reset link (bad, used or expired)
    CHANGE_PASSWORD = "change_password"  # a WRONG current password


class RequestAttempt(Base):
    """One row per try we count for a rate limit. Kept as history.

    Each limit counts the rows of one `action` by email or by IP address within a time window.
    """

    __tablename__ = "request_attempts"
    __table_args__ = (
        Index("ix_request_attempts_action_email_created_at", "action", "email", "created_at"),
        Index("ix_request_attempts_action_ip_created_at", "action", "ip_address", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    action: Mapped[str] = mapped_column(String(30), server_default=AttemptAction.LOGIN.value)
    # As typed, lowercased (may not exist). NULL for reset_password: a reset only has a token.
    email: Mapped[str | None] = mapped_column(String(255))
    ip_address: Mapped[str | None] = mapped_column(String(45))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class PasswordResetToken(Base):
    """One row per "forgot password" link. Works once, for 1 hour."""

    __tablename__ = "password_reset_tokens"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)  # never the real token
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # set when used
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
