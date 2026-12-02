"""Users endpoints about the logged-in user: GET /users/me and GET /users/me/memberships."""

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.companies.models import Company
from app.core.database import get_db
from app.memberships.models import Membership
from app.users.models import User
from app.users.schemas import MembershipResponse, UserResponse

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me")
def me(user: Annotated[User, Depends(get_current_user)]) -> UserResponse:
    """Who am I? Needs a valid access token."""
    return UserResponse.model_validate(user, from_attributes=True)


@router.get("/me/memberships")
def my_memberships(
    user: Annotated[User, Depends(get_current_user)], db: Annotated[Session, Depends(get_db)]
) -> list[MembershipResponse]:
    """Where can I work? The app uses this for the company picker after login.

    Only active memberships, in active companies (or with no company).
    """
    memberships = db.scalars(
        select(Membership)
        .outerjoin(Company, Membership.company_id == Company.id)
        .where(
            Membership.user_id == user.id,
            Membership.is_active,
            or_(Membership.company_id.is_(None), Company.is_active),
        )
        .order_by(Membership.created_at)
    )
    return [MembershipResponse.model_validate(m, from_attributes=True) for m in memberships]
