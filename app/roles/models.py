"""The roles and role_permissions tables.

A role is a named bundle of permissions, for example "Cashier".
Its level says what kind of person can hold it:
- system:   our dev team (System Admin)
- platform: the CEO side (CEO, CEO staff)
- company:  people inside a client company (Manager, Cashier...)

Created by hand in PostgreSQL; these classes must match it exactly.
"""

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


class RoleLevel(StrEnum):
    SYSTEM = "system"
    PLATFORM = "platform"
    COMPANY = "company"


class Role(Base):
    __tablename__ = "roles"
    __table_args__ = (
        CheckConstraint("level IN ('system', 'platform', 'company')", name="roles_level_valid"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    level: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    permissions: Mapped[list["RolePermission"]] = relationship(
        cascade="all, delete-orphan", lazy="selectin"
    )

    @property
    def permission_names(self) -> list[str]:
        return sorted(p.permission for p in self.permissions)


class RolePermission(Base):
    """One row = "this role has this permission". The name must be in PERMISSIONS."""

    __tablename__ = "role_permissions"

    role_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True
    )
    permission: Mapped[str] = mapped_column(String(100), primary_key=True)
