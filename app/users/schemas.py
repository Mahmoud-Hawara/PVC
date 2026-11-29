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
