"""Roles logic, kept out of the router so it is easy to test and reuse."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.roles.models import Role, RolePermission
from app.roles.permissions import Permission


class RoleNameTaken(Exception):
    pass


class UnknownPermissions(Exception):
    def __init__(self, names: list[str]):
        self.names = names


def list_roles(db: Session) -> list[Role]:
    return list(db.scalars(select(Role).order_by(Role.level, Role.name)))


def create_role(db: Session, name: str, level: str, permissions: list[str]) -> Role:
    name = name.strip()
    unknown = sorted(set(permissions) - {p.value for p in Permission})
    if unknown:
        raise UnknownPermissions(unknown)
    if db.scalar(select(Role).where(Role.name == name)):
        raise RoleNameTaken
    role = Role(
        name=name,
        level=level,
        permissions=[RolePermission(permission=p) for p in sorted(set(permissions))],
    )
    db.add(role)
    db.commit()
    return role
