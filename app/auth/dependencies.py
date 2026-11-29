"""`get_current_user`: add it to any endpoint that needs a logged-in user."""

from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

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
    user_id = read_access_token(credentials.credentials)
    if user_id is None:
        raise NOT_AUTHENTICATED
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise NOT_AUTHENTICATED
    return user
