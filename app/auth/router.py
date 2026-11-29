"""Auth endpoints: /auth/login, /auth/refresh, /auth/logout, /auth/me."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.auth import service
from app.auth.dependencies import get_current_user
from app.auth.schemas import LoginRequest, MeResponse, RefreshRequest, TokenResponse
from app.core.database import get_db
from app.users.models import User

router = APIRouter(prefix="/auth", tags=["auth"])

DB = Annotated[Session, Depends(get_db)]


@router.post("/login")
def login(body: LoginRequest, db: DB) -> TokenResponse:
    """Email + password in, access token + refresh token out."""
    try:
        return service.login(db, body.email, body.password, body.remember_me)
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


@router.get("/me")
def me(user: Annotated[User, Depends(get_current_user)]) -> MeResponse:
    """Who am I? Needs a valid access token."""
    return MeResponse.model_validate(user, from_attributes=True)
