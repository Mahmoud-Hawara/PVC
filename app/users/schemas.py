"""What the users endpoints send back (shown in Swagger). Never includes the password hash."""

import uuid

from pydantic import BaseModel, Field


class UserResponse(BaseModel):
    id: uuid.UUID
    first_name: str
    last_name: str
    email: str
    phone: str | None
    image_url: str | None


class MembershipCompany(BaseModel):
    id: uuid.UUID = Field(description="Send this as X-Company-Id for company endpoints.")
    name: str = Field(examples=["Cairo Parking Co."])


class MembershipRole(BaseModel):
    id: uuid.UUID
    name: str = Field(examples=["Cashier"])
    level: str = Field(description="system, platform or company.", examples=["company"])


class MembershipResponse(BaseModel):
    """One place the user can work in. company is null for system and platform roles."""

    id: uuid.UUID
    company: MembershipCompany | None = Field(description="null for system and platform roles.")
    role: MembershipRole


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(examples=["your-current-password"])
    new_password: str = Field(min_length=8, description="At least 8 characters.")
