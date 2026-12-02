"""Auth endpoints: /auth/login, /auth/refresh, /auth/logout."""

import math
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.auth import service
from app.auth.schemas import LoginRequest, RefreshRequest, TokenResponse
from app.core.database import get_db
from app.core.errors import error_response

router = APIRouter(prefix="/auth", tags=["auth"])

DB = Annotated[Session, Depends(get_db)]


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
    ip_address = request.client.host if request.client else None
    try:
        return service.login(db, body.email, body.password, body.remember_me, ip_address)
    except service.TooManyAttempts as blocked:
        minutes = math.ceil(blocked.retry_after_seconds / 60)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed attempts. Try again in {minutes} minute(s).",
            headers={"Retry-After": str(blocked.retry_after_seconds)},
        ) from None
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
