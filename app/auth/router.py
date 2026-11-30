"""Auth endpoints: /auth/login, /auth/refresh, /auth/logout."""

import math
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.auth import service
from app.auth.schemas import LoginRequest, RefreshRequest, TokenResponse
from app.core.database import get_db

router = APIRouter(prefix="/auth", tags=["auth"])

DB = Annotated[Session, Depends(get_db)]


@router.post("/login")
def login(body: LoginRequest, db: DB, request: Request) -> TokenResponse:
    """Email + password in, access token + refresh token out.

    After 5 wrong tries for one email from one IP (or 50 from one IP) in 15 minutes,
    replies 429 until the block ends.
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


@router.post("/refresh")
def refresh(body: RefreshRequest, db: DB) -> TokenResponse:
    """Swap a refresh token for a new pair. Each refresh token works only once."""
    try:
        return service.refresh(db, body.refresh_token)
    except service.InvalidCredentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(body: RefreshRequest, db: DB) -> None:
    """Cancel this device's refresh token."""
    service.logout(db, body.refresh_token)
