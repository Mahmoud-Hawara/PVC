"""Users endpoints. For now only GET /users/me; the rest come in the users endpoints step."""

from typing import Annotated

from fastapi import APIRouter, Depends

from app.auth.dependencies import get_current_user
from app.users.models import User
from app.users.schemas import UserResponse

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me")
def me(user: Annotated[User, Depends(get_current_user)]) -> UserResponse:
    """Who am I? Needs a valid access token."""
    return UserResponse.model_validate(user, from_attributes=True)
