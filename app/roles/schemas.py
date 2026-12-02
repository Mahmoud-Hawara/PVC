"""What the roles endpoints receive and send back (shown in Swagger)."""

import uuid
from typing import Literal

from pydantic import BaseModel, Field


class PermissionResponse(BaseModel):
    name: str = Field(examples=["roles.create"])
    resource: str = Field(description="Group the checkboxes by this.", examples=["roles"])
    action: str = Field(description="read, create, update or delete.", examples=["create"])
    description: str = Field(examples=["Create roles"])


class RoleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100, examples=["CEO"])
    # System roles are not created from the API (the System Admin role comes from create_admin).
    level: Literal["platform", "company"] = Field(
        description="platform = CEO side. company = people inside a client company."
    )
    permissions: list[str] = Field(
        default=[],
        description="Names from GET /system/permissions.",
        examples=[["companies.read", "companies.create"]],
    )


class RoleResponse(BaseModel):
    id: uuid.UUID
    name: str = Field(examples=["CEO"])
    level: str = Field(examples=["platform"])
    permissions: list[str] = Field(examples=[["companies.create", "companies.read"]])
