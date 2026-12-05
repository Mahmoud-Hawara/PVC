"""Checks the script that creates the first user from the terminal."""

import pytest

from app.roles.permissions import SYSTEM_ADMIN_PERMISSIONS, Permission
from app.users.create_admin import create_user


def test_saves_a_hash_not_the_real_password(db):
    user = create_user(db, "Mahmoud", "Hawara", "Mahmoud@Example.com", "secret-password")

    assert user.id is not None
    assert user.email == "mahmoud@example.com"  # lowercased
    assert user.password_hash != "secret-password"
    assert user.password_hash.startswith("$argon2id$")


def test_refuses_an_email_that_already_exists(db):
    create_user(db, "Mahmoud", "Hawara", "mahmoud@example.com", "secret-password")

    with pytest.raises(ValueError, match="already exists"):
        create_user(db, "Other", "Person", "MAHMOUD@example.com", "another-password")


def test_refuses_a_short_password(db):
    with pytest.raises(ValueError, match="at least 8 characters"):
        create_user(db, "Mahmoud", "Hawara", "mahmoud@example.com", "short")


def test_refuses_an_invalid_email(db):
    with pytest.raises(ValueError, match="valid email"):
        create_user(db, "Mahmoud", "Hawara", "not-an-email", "secret-password")


def test_make_system_admin_creates_the_role_and_membership(db):
    from app.users.create_admin import make_system_admin

    user = create_user(db, "Mahmoud", "Hawara", "mahmoud@example.com", "secret-password")
    membership = make_system_admin(db, user)

    assert membership.company_id is None
    assert membership.role.name == "System Admin"
    assert membership.role.level == "system"
    assert set(membership.role.permission_names) == {p.value for p in SYSTEM_ADMIN_PERMISSIONS}


def test_make_system_admin_twice_is_safe_and_keeps_one_role(db):
    from sqlalchemy import func, select

    from app.roles.models import Role
    from app.users.create_admin import make_system_admin

    first = create_user(db, "Mahmoud", "Hawara", "mahmoud@example.com", "secret-password")
    second = create_user(db, "Other", "Dev", "dev@example.com", "secret-password")
    make_system_admin(db, first)
    make_system_admin(db, first)
    make_system_admin(db, second)

    assert db.scalar(select(func.count()).select_from(Role)) == 1


def test_rerunning_syncs_the_system_admin_role_to_exactly_the_list(db):
    """Missing permissions are added and extra ones (like companies.create) removed."""
    from app.roles.models import Role, RolePermission
    from app.users.create_admin import make_system_admin

    old_role = Role(
        name="System Admin",
        level="system",
        permissions=[
            RolePermission(permission=Permission.ROLES_READ),
            RolePermission(permission=Permission.COMPANIES_CREATE),
        ],
    )
    db.add(old_role)
    user = create_user(db, "Mahmoud", "Hawara", "mahmoud@example.com", "secret-password")

    membership = make_system_admin(db, user)

    assert set(membership.role.permission_names) == {p.value for p in SYSTEM_ADMIN_PERMISSIONS}
    assert "companies.create" not in membership.role.permission_names
