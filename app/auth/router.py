"""Auth endpoints: getting in. Login, refresh, logout, forgot and reset password."""

from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.auth import service
from app.auth.schemas import (
    ForgotPasswordRequest,
    LoginRequest,
    MessageResponse,
    RefreshRequest,
    ResetPasswordRequest,
    TokenResponse,
)
from app.core.database import get_db
from app.core.email import send_email
from app.core.errors import error_response, too_many_requests

router = APIRouter(prefix="/auth", tags=["auth"])

DB = Annotated[Session, Depends(get_db)]


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post(
    "/login",
    summary="Log in",
    responses={
        401: error_response(
            "Wrong email or password, or the account is deactivated",
            "Incorrect email or password",
        ),
        429: error_response(
            "Too many wrong tries. The Retry-After header says how many seconds to wait",
            "Too many failed attempts. Try again in 15 minute(s).",
        ),
    },
)
def login(body: LoginRequest, db: DB, request: Request) -> TokenResponse:
    """Send email + password, get an **access token** (15 minutes) and a **refresh token**
    (1 day, or 30 days with `remember_me`). Each login starts a new session (one device).

    After 5 wrong tries for one email from one IP (or 50 from one IP) within 15 minutes,
    login answers 429 until the block ends, even with the right password.
    """
    try:
        return service.login(db, body.email, body.password, body.remember_me, _ip(request))
    except service.TooManyAttempts as blocked:
        raise too_many_requests("Too many failed attempts", blocked.retry_after_seconds) from None
    except service.InvalidCredentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None


@router.post(
    "/refresh",
    summary="Get new tokens",
    responses={
        401: error_response(
            "The refresh token is wrong, expired, already used, or logged out",
            "Invalid or expired refresh token",
        )
    },
)
def refresh(body: RefreshRequest, db: DB) -> TokenResponse:
    """Swap the refresh token for a new access token + refresh token, in the same session.

    Each refresh token works **only once**: always keep the newest one.
    """
    try:
        return service.refresh(db, body.refresh_token)
    except service.InvalidCredentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, summary="Log out")
def logout(body: RefreshRequest, db: DB) -> None:
    """End this device's session. Its access token stops working **immediately**.

    Always answers 204, even if the token was already logged out (safe to call twice).
    """
    service.logout(db, body.refresh_token)


FORGOT_ANSWER = "If this email has an account, we sent a link to reset the password."


@router.post(
    "/forgot-password",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Forgot password: email a reset link",
    responses={
        429: error_response(
            "More than 20 requests from this IP today. Retry-After says how many seconds to wait",
            "Too many requests. Try again in 24 hour(s).",
        )
    },
)
def forgot_password(
    body: ForgotPasswordRequest, db: DB, request: Request, background: BackgroundTasks
) -> MessageResponse:
    """Emails a link to reset the password. The link works **once**, for **1 hour**.

    Always answers 202 with the same message, even if the email has no account, so nobody
    can use this to find out who has an account. At most 3 emails per email address per hour
    (more requests are quietly ignored).
    """
    try:
        email = service.forgot_password(db, body.email, _ip(request))
    except service.TooManyAttempts as blocked:
        raise too_many_requests("Too many requests", blocked.retry_after_seconds) from None
    if email is not None:
        background.add_task(send_email, email.to, email.subject, email.body)
    return MessageResponse(message=FORGOT_ANSWER)


@router.post(
    "/reset-password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Reset password with the emailed link",
    responses={
        400: error_response(
            "The link is wrong, already used, or older than 1 hour",
            "This link is invalid or expired",
        ),
        429: error_response(
            "5 wrong links from this IP within 15 minutes",
            "Too many wrong links. Try again in 15 minute(s).",
        ),
    },
)
def reset_password(body: ResetPasswordRequest, db: DB, request: Request) -> None:
    """Send the `token` from the reset link and the new password (at least 8 characters).

    The user is **logged out of every device** and must log in again with the new password.
    """
    try:
        service.reset_password(db, body.token, body.new_password, _ip(request))
    except service.TooManyAttempts as blocked:
        raise too_many_requests("Too many wrong links", blocked.retry_after_seconds) from None
    except service.InvalidResetToken:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="This link is invalid or expired"
        ) from None
