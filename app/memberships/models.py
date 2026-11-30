"""The memberships table: who is in which company, with which role.

One row = one person in one company. Examples:
    Sara,    Company A, Cashier
    Sara,    Company B, Manager
    Mahmoud, (none),    System Admin   <- system and platform people have no company

Created by hand in PostgreSQL; this class must match it exactly.
"""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.companies.models import Company
from app.core.database import Base
from app.roles.models import Role


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (
        # One row per person per company. NULLS NOT DISTINCT makes this also true for
        # "no company": a person can't have two system/platform memberships.
        UniqueConstraint(
            "user_id",
            "company_id",
            name="memberships_user_company_unique",
            postgresql_nulls_not_distinct=True,
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    company_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("companies.id"), index=True)
    # No ondelete: the database refuses to delete a role that people still have.
    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("roles.id"), index=True)
    # False = removed from this company (other memberships are not affected).
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default="true")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    role: Mapped[Role] = relationship(lazy="joined")
    company: Mapped[Company | None] = relationship(lazy="joined")
