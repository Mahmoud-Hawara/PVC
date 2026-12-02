"""How errors look in the API, so Swagger can show them.

Every error the API returns has the same shape: {"detail": "what went wrong"}.
Use `error_response()` in an endpoint's `responses=` to document one.
"""

from typing import Any

from pydantic import BaseModel, Field


class ErrorResponse(BaseModel):
    detail: str = Field(description="What went wrong, in plain words.")


def error_response(description: str, example: str) -> dict[str, Any]:
    """One documented error, e.g. error_response("Name taken", "A role with this name...")."""
    return {
        "model": ErrorResponse,
        "description": description,
        "content": {"application/json": {"example": {"detail": example}}},
    }
