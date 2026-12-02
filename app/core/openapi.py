"""Builds the Swagger page (OpenAPI), and adds "Who can call it" to every endpoint automatically.

The access line is read from the endpoint's own guard, so the docs can never disagree with
the code:
- an endpoint with a guard (SystemGuard, PlatformGuard, CompanyGuard) -> the guard's level
  and permission, plus its 401 / 403 errors
- an endpoint with get_current_user -> "any logged-in user", plus its 401 error
- anything else -> "anyone, no login needed"
"""

from typing import Any

from fastapi import FastAPI, routing
from fastapi.dependencies.models import Dependant
from fastapi.openapi.utils import get_openapi
from fastapi.routing import APIRoute

from app.auth.dependencies import Guard, get_current_user
from app.core.errors import error_response

DESCRIPTION = """
Backend for the parking, valet and car-wash platform.

## How to log in here
1. Call **POST /auth/login** with your email and password.
2. Copy the `access_token` from the answer.
3. Click **Authorize** (top right) and paste it under **HTTPBearer**.
4. For company endpoints, also fill **X-Company-Id** with the company's id
   (get it from **GET /users/me/memberships**). Leave it empty otherwise.

The access token lasts 15 minutes. Get a new one with **POST /auth/refresh**.

## Who can call what
Every endpoint says it under **Who can call it**:
- **anyone**: no login needed
- **any logged-in user**
- **system / platform / company roles with a permission**: your role must be of that level
  *and* have that permission

## Errors
Every error looks like `{"detail": "..."}`.
- **401**: we don't know who you are (no token, expired token, logged out)
- **403**: we know you, but you're not allowed to do this
- **422**: the request body is wrong (a missing or invalid field)
"""

TAGS = [
    {"name": "auth", "description": "Log in, get new tokens, log out."},
    {"name": "users", "description": "About the logged-in user: profile and companies."},
    {"name": "system", "description": "Our team's tools: roles and permissions."},
    {"name": "health", "description": "Is the API up?"},
]

NOT_LOGGED_IN = error_response("Not logged in, or the token expired", "Not authenticated")
NOT_ALLOWED = error_response(
    "Logged in, but your role is not allowed here", "You are not allowed to do this"
)
COMPANY_MISSING = error_response(
    "Company endpoint called without a valid X-Company-Id", "X-Company-Id header is required"
)


def _calls(dependant: Dependant) -> list[Any]:
    """Every dependency an endpoint uses, including dependencies of dependencies."""
    found = []
    for sub in dependant.dependencies:
        found.append(sub.call)
        found.extend(_calls(sub))
    return found


def _access(route: Any) -> tuple[str, dict[str, dict]]:
    """The 'Who can call it' text and the errors that come with it."""
    calls = _calls(route.dependant)
    guard = next((c for c in calls if isinstance(c, Guard)), None)
    if guard is not None:
        errors = {"401": NOT_LOGGED_IN, "403": NOT_ALLOWED}
        if guard.needs_company:
            errors["400"] = COMPANY_MISSING
        return guard.describe(), errors
    if get_current_user in calls:
        return "any logged-in user", {"401": NOT_LOGGED_IN}
    return "anyone, no login needed", {}


def _as_openapi(errors: dict[str, dict]) -> dict[str, dict]:
    return {
        code: {
            "description": e["description"],
            "content": {
                "application/json": {
                    "schema": {"$ref": "#/components/schemas/ErrorResponse"},
                    "example": e["content"]["application/json"]["example"],
                }
            },
        }
        for code, e in errors.items()
    }


def install(app: FastAPI) -> None:
    """Replace FastAPI's default schema builder with ours."""

    def build() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=DESCRIPTION,
            routes=app.routes,
            tags=TAGS,
        )
        schema.setdefault("components", {}).setdefault("schemas", {})["ErrorResponse"] = {
            "type": "object",
            "properties": {"detail": {"type": "string", "description": "What went wrong."}},
            "required": ["detail"],
        }
        # iter_route_contexts also walks included routers, giving each endpoint's full path.
        for route in routing.iter_route_contexts(app.routes):
            if not isinstance(route.original_route, APIRoute) or not route.include_in_schema:
                continue
            who, errors = _access(route)
            for method in route.methods:
                operation = schema["paths"][route.path_format][method.lower()]
                operation["description"] = f"**Who can call it:** {who}\n\n" + operation.get(
                    "description", ""
                )
                operation.setdefault("responses", {}).update(_as_openapi(errors))
                operation["x-access"] = who
        app.openapi_schema = schema
        return schema

    app.openapi = build  # type: ignore[method-assign]
