"""What the auth endpoints receive and send back (shown in Swagger)."""

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    email: str = Field(description="Not case-sensitive.", examples=["admin@example.com"])
    password: str = Field(examples=["your-password"])
    remember_me: bool = Field(
        default=False, description="true = stay logged in for 30 days instead of 1."
    )


class RefreshRequest(BaseModel):
    refresh_token: str = Field(description="The refresh token from login or the last refresh.")


class TokenResponse(BaseModel):
    access_token: str = Field(
        description="Send it as `Authorization: Bearer <token>`. Lasts 15 minutes."
    )
    refresh_token: str = Field(description="Use it once with POST /auth/refresh. Keep it secret.")
    token_type: str = Field(default="bearer", description="Always 'bearer'.")


class ForgotPasswordRequest(BaseModel):
    email: str = Field(description="Not case-sensitive.", examples=["sara@example.com"])


class ResetPasswordRequest(BaseModel):
    token: str = Field(description="The `token` from the link in the reset email.")
    new_password: str = Field(min_length=8, description="At least 8 characters.")


class MessageResponse(BaseModel):
    message: str
