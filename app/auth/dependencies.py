"""`get_current_user`: add it to any endpoint that needs a logged-in user."""

from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import exists, func, select
from sqlalchemy.orm import Session

from app.auth.models import RefreshToken
from app.core.database import get_db
from app.core.security import read_access_token
from app.users.models import User

# Reads "Authorization: Bearer <token>" and adds the "Authorize" button in Swagger.
_bearer = HTTPBearer(auto_error=False)

NOT_AUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    if credentials is None:
        raise NOT_AUTHENTICATED
    ids = read_access_token(credentials.credentials)
    if ids is None:
        raise NOT_AUTHENTICATED
    user_id, session_id = ids

    # One query: the user exists, is active, and their session is still open
    # (not logged out, not cancelled, not expired).
    session_is_open = exists().where(
        RefreshToken.session_id == session_id,
        RefreshToken.user_id == user_id,
        RefreshToken.revoked_at.is_(None),
        RefreshToken.expires_at > func.now(),
    )
    user = db.scalar(select(User).where(User.id == user_id, User.is_active, session_is_open))
    if user is None:
        raise NOT_AUTHENTICATED
    return user
