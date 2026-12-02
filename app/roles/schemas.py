"""What the roles endpoints receive and send back (shown in Swagger)."""

import uuid
from typing import Literal

from pydantic import BaseModel, Field


class PermissionResponse(BaseModel):
    name: str  # e.g. "roles.create"
    resource: str  # "roles": group the checkboxes by this
    action: str  # "create"
    description: str


class RoleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    # System roles are not created from the API (the System Admin role comes from create_admin).
    level: Literal["platform", "company"]
    permissions: list[str] = []


class RoleResponse(BaseModel):
    id: uuid.UUID
    name: str
    level: str
    permissions: list[str]
