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


@router.get("/me", summary="My profile")
def me(user: Annotated[User, Depends(get_current_user)]) -> UserResponse:
    """The logged-in user's profile."""
    return UserResponse.model_validate(user, from_attributes=True)


@router.get("/me/memberships", summary="My companies and roles")
def my_memberships(
    user: Annotated[User, Depends(get_current_user)], db: Annotated[Session, Depends(get_db)]
) -> list[MembershipResponse]:
    """Every place the logged-in user can work, with their role there.
    The app uses it for the company picker after login.

    `company` is `null` for system and platform roles. Only active memberships in active
    companies are listed.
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
