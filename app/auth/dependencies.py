"""Checks that run before an endpoint (FastAPI "dependencies").

- get_current_user: "who are you?" Any logged-in user.
- system_guard():   system roles only (System Admin).
- platform_guard(permission, allow_system=False):
      a platform role (CEO side) with that permission,
      or the System Admin if the endpoint says allow_system=True.
- company_guard(permission):
      reads the X-Company-Id header; you must be an active member of that active company,
      and your role there must have that permission.

Each guard returns a Caller: the user plus the membership they are acting with.
Failing "who are you?" gives 401. Failing "are you allowed?" gives 403.
"""

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import exists, func, select
from sqlalchemy.orm import Session

from app.auth.models import RefreshToken
from app.companies.models import Company
from app.core.database import get_db
from app.core.security import read_access_token
from app.memberships.models import Membership
from app.roles.models import Role, RoleLevel
from app.roles.permissions import PERMISSIONS
from app.users.models import User

# Reads "Authorization: Bearer <token>" and adds the "Authorize" button in Swagger.
_bearer = HTTPBearer(auto_error=False)

NOT_AUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)

NOT_ALLOWED = HTTPException(
    status_code=status.HTTP_403_FORBIDDEN, detail="You are not allowed to do this"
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


@dataclass
class Caller:
    """Who is calling, and with which membership (role, and company if any)."""

    user: User
    membership: Membership


def _membership_without_company(db: Session, user: User) -> Membership | None:
    """The user's active system or platform membership (at most one exists)."""
    return db.scalar(
        select(Membership).where(
            Membership.user_id == user.id,
            Membership.company_id.is_(None),
            Membership.is_active,
        )
    )


def _check_known(permission: str) -> None:
    """Catch typos when the app starts, not when a user calls the endpoint."""
    if permission not in PERMISSIONS:
        raise ValueError(f"Unknown permission '{permission}'. Add it to app/roles/permissions.py.")


def system_guard() -> Callable[..., Caller]:
    """System roles only. Usage: Depends(system_guard())"""

    def guard(
        user: Annotated[User, Depends(get_current_user)],
        db: Annotated[Session, Depends(get_db)],
    ) -> Caller:
        membership = _membership_without_company(db, user)
        if membership is None or membership.role.level != RoleLevel.SYSTEM:
            raise NOT_ALLOWED
        return Caller(user, membership)

    return guard


def platform_guard(permission: str, allow_system: bool = False) -> Callable[..., Caller]:
    """Platform roles with this permission; plus the System Admin if allow_system=True.

    Usage: Depends(platform_guard("companies.view", allow_system=True))
    """
    _check_known(permission)

    def guard(
        user: Annotated[User, Depends(get_current_user)],
        db: Annotated[Session, Depends(get_db)],
    ) -> Caller:
        membership = _membership_without_company(db, user)
        if membership is None:
            raise NOT_ALLOWED
        role = membership.role
        if role.level == RoleLevel.PLATFORM and permission in role.permission_names:
            return Caller(user, membership)
        if allow_system and role.level == RoleLevel.SYSTEM:
            return Caller(user, membership)
        raise NOT_ALLOWED

    return guard


def company_guard(permission: str) -> Callable[..., Caller]:
    """Members of the company in the X-Company-Id header, whose role has this permission.

    Usage: Depends(company_guard("parking.close"))
    """
    _check_known(permission)

    def guard(
        user: Annotated[User, Depends(get_current_user)],
        db: Annotated[Session, Depends(get_db)],
        x_company_id: Annotated[uuid.UUID | None, Header()] = None,
    ) -> Caller:
        if x_company_id is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="X-Company-Id header is required"
            )
        membership = db.scalar(
            select(Membership)
            .join(Company, Membership.company_id == Company.id)
            .join(Role, Membership.role_id == Role.id)
            .where(
                Membership.user_id == user.id,
                Membership.company_id == x_company_id,
                Membership.is_active,
                Company.is_active,
                Role.level == RoleLevel.COMPANY,
            )
        )
        if membership is None or permission not in membership.role.permission_names:
            raise NOT_ALLOWED
        return Caller(user, membership)

    return guard
