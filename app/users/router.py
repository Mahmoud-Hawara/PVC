"""Users endpoints about the logged-in user: their profile, companies, and password."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.auth.service import TooManyAttempts
from app.companies.models import Company
from app.core.database import get_db
from app.core.errors import error_response, too_many_requests
from app.memberships.models import Membership
from app.users import service
from app.users.models import User
from app.users.schemas import ChangePasswordRequest, MembershipResponse, UserResponse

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


@router.put(
    "/me/password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Change my password",
    responses={
        400: error_response("The current password is wrong", "Current password is incorrect"),
        429: error_response(
            "5 wrong current passwords within 15 minutes",
            "Too many wrong passwords. Try again in 15 minute(s).",
        ),
    },
)
def change_my_password(
    body: ChangePasswordRequest,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    request: Request,
) -> None:
    """Send the current password and a new one (at least 8 characters).

    Then the user is **logged out of every device, including this one**, and logs in again
    with the new password.
    """
    ip_address = request.client.host if request.client else None
    try:
        service.change_password(db, user, body.current_password, body.new_password, ip_address)
    except TooManyAttempts as blocked:
        raise too_many_requests("Too many wrong passwords", blocked.retry_after_seconds) from None
    except service.WrongCurrentPassword:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect"
        ) from None
