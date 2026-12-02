"""System endpoints for roles and permissions."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.auth.dependencies import Caller, SystemGuard
from app.core.database import get_db
from app.roles import service
from app.roles.models import Role
from app.roles.permissions import DESCRIPTIONS, Permission
from app.roles.schemas import PermissionResponse, RoleCreate, RoleResponse

router = APIRouter(prefix="/system", tags=["system"])


def _to_response(role: Role) -> RoleResponse:
    return RoleResponse(
        id=role.id, name=role.name, level=role.level, permissions=role.permission_names
    )


@router.get("/permissions")
def list_permissions(
    _: Annotated[Caller, Depends(SystemGuard(Permission.PERMISSIONS_READ))],
) -> list[PermissionResponse]:
    """Every permission that exists (the checkboxes when creating a role)."""
    return [
        PermissionResponse(
            name=p.value, resource=p.resource, action=p.action, description=DESCRIPTIONS[p]
        )
        for p in Permission
    ]


@router.get("/roles")
def list_roles(
    _: Annotated[Caller, Depends(SystemGuard(Permission.ROLES_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> list[RoleResponse]:
    return [_to_response(role) for role in service.list_roles(db)]


@router.post("/roles", status_code=status.HTTP_201_CREATED)
def create_role(
    body: RoleCreate,
    _: Annotated[Caller, Depends(SystemGuard(Permission.ROLES_CREATE))],
    db: Annotated[Session, Depends(get_db)],
) -> RoleResponse:
    """Create a platform or company role from existing permissions."""
    try:
        role = service.create_role(db, body.name, body.level, body.permissions)
    except service.UnknownPermissions as error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown permissions: {', '.join(error.names)}",
        ) from None
    except service.RoleNameTaken:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="A role with this name already exists"
        ) from None
    return _to_response(role)
