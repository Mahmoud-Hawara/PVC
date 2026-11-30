"""What the users endpoints send back (shown in Swagger). Never includes the password hash."""

import uuid

from pydantic import BaseModel


class UserResponse(BaseModel):
    id: uuid.UUID
    first_name: str
    last_name: str
    email: str
    phone: str | None
    image_url: str | None


class MembershipCompany(BaseModel):
    id: uuid.UUID
    name: str


class MembershipRole(BaseModel):
    id: uuid.UUID
    name: str
    level: str


class MembershipResponse(BaseModel):
    """One place the user can work in. company is null for system and platform roles."""

    id: uuid.UUID
    company: MembershipCompany | None
    role: MembershipRole
