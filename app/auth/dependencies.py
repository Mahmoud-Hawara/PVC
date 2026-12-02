"""Checks that run before an endpoint (FastAPI "dependencies").

- get_current_user: "who are you?" Any logged-in user.
- The guards: "are you allowed?" They all work exactly the same way (see Guard).
  The only differences: which role level is allowed, and the permission.

      SystemGuard(Permission.ROLES_CREATE)       system roles only
      PlatformGuard(Permission.COMPANIES_READ)   platform roles only (CEO side)
      CompanyGuard(Permission.PARKING_CLOSE)     company roles only, company from X-Company-Id

Failing "who are you?" gives 401. Failing "are you allowed?" gives 403.
"""

import uuid
from dataclasses import dataclass
from typing import Annotated, ClassVar

from fastapi import Depends, HTTPException, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import exists, func, or_, select
from sqlalchemy.orm import Session

from app.auth.models import RefreshToken
from app.companies.models import Company
from app.core.database import get_db
from app.core.security import read_access_token
from app.memberships.models import Membership
from app.roles.models import RoleLevel
from app.roles.permissions import Permission
from app.users.models import User

# Reads "Authorization: Bearer <token>" and adds the "Authorize" button in Swagger.
_bearer = HTTPBearer(auto_error=False, description="Paste the access_token from POST /auth/login.")

# Reads "X-Company-Id: <company id>". Only CompanyGuard uses it.
# It also appears in Swagger's "Authorize" dialog, so you can set it once there.
_company_header = APIKeyHeader(
    name="X-Company-Id",
    scheme_name="X-Company-Id",
    auto_error=False,
    description="Only for company endpoints: the company id from GET /users/me/memberships.",
)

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


class Guard:
    """The one and only access check. Every guard runs these same 4 steps:

    1. Who are you?                        (get_current_user, else 401)
    2. Find your active membership:        in the company from X-Company-Id if this guard
                                           needs a company, otherwise the one with no company
    3. Is your role's level allowed here?  (else 403)
    4. Does your role have the permission? (else 403)

    Children only set `level` and `needs_company`. Nothing else is different.
    """

    level: ClassVar[RoleLevel]
    needs_company: ClassVar[bool]

    def __init__(self, permission: Permission):
        # Catch mistakes when the app starts, not when a user calls the endpoint.
        try:
            self.permission = Permission(permission)
        except ValueError:
            raise ValueError(
                f"Unknown permission '{permission}'. Add it to app/roles/permissions.py."
            ) from None

    def describe(self) -> str:
        """'Who can call it', shown in Swagger for every endpoint that uses this guard."""
        text = f"**{self.level.value}** roles with the permission `{self.permission.value}`"
        if self.needs_company:
            text += ", in the company sent in the `X-Company-Id` header"
        return text

    def __call__(
        self,
        user: Annotated[User, Depends(get_current_user)],
        db: Annotated[Session, Depends(get_db)],
        company_header: Annotated[str | None, Depends(_company_header)],
    ) -> Caller:
        company_id = self._company_id(company_header) if self.needs_company else None

        membership = db.scalar(
            select(Membership)
            .outerjoin(Company, Membership.company_id == Company.id)
            .where(
                Membership.user_id == user.id,
                Membership.company_id.is_not_distinct_from(company_id),
                Membership.is_active,
                or_(Membership.company_id.is_(None), Company.is_active),
            )
        )
        if membership is None or membership.role.level != self.level:
            raise NOT_ALLOWED
        if self.permission not in membership.role.permission_names:
            raise NOT_ALLOWED
        return Caller(user, membership)

    @staticmethod
    def _company_id(header: str | None) -> uuid.UUID:
        if header is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="X-Company-Id header is required"
            )
        try:
            return uuid.UUID(header)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="X-Company-Id is not a valid id"
            ) from None


class SystemGuard(Guard):
    level = RoleLevel.SYSTEM
    needs_company = False


class PlatformGuard(Guard):
    level = RoleLevel.PLATFORM
    needs_company = False


class CompanyGuard(Guard):
    level = RoleLevel.COMPANY
    needs_company = True
