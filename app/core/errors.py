"""How errors look in the API, so Swagger can show them.

Every error the API returns has the same shape: {"detail": "what went wrong"}.
Use `error_response()` in an endpoint's `responses=` to document one.
"""

import math
from typing import Any

from fastapi import HTTPException, status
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


def too_many_requests(what: str, retry_after_seconds: int) -> HTTPException:
    """A 429 with a Retry-After header, e.g. "Too many requests. Try again in 3 minute(s)."."""
    minutes = math.ceil(retry_after_seconds / 60)
    wait = f"{math.ceil(minutes / 60)} hour(s)" if minutes > 60 else f"{minutes} minute(s)"
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=f"{what}. Try again in {wait}.",
        headers={"Retry-After": str(retry_after_seconds)},
    )
