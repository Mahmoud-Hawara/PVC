"""Rules for a logged-in user changing their own account."""

from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.auth.models import AttemptAction, RequestAttempt
from app.auth.service import (
    TooManyAttempts,
    log_out_everywhere,
    recent_attempts,
    record_attempt,
    seconds_until_allowed,
)
from app.core.config import get_settings
from app.core.security import hash_password, verify_password
from app.users.models import User


class WrongCurrentPassword(Exception):
    """The current password typed doesn't match."""


def change_password(
    db: Session, user: User, current_password: str, new_password: str, ip_address: str | None
) -> None:
    """Check the current password, set the new one, then log out of every device.

    Limit: at most `change_password_max_failures` (5) wrong current passwords per user within
    `change_password_block_minutes` (15). Checked before the password, like login.
    """
    settings = get_settings()
    now = datetime.now(UTC)
    minutes = settings.change_password_block_minutes

    failures = recent_attempts(
        db,
        AttemptAction.CHANGE_PASSWORD,
        now - timedelta(minutes=minutes),
        settings.change_password_max_failures,
        RequestAttempt.email == user.email,
    )
    retry_after = seconds_until_allowed(
        failures, settings.change_password_max_failures, minutes, now
    )
    if retry_after:
        raise TooManyAttempts(retry_after)

    if not verify_password(current_password, user.password_hash):
        record_attempt(db, AttemptAction.CHANGE_PASSWORD, user.email, ip_address, now)
        db.commit()
        raise WrongCurrentPassword

    user.password_hash = hash_password(new_password)
    log_out_everywhere(db, user.id, now)
    db.commit()
