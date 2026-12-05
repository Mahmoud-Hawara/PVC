"""Create a System Admin from the terminal (there is no signup endpoint).

Run it with:

    uv run python -m app.users.create_admin

It asks for the email first:
- New email: asks for name and password, creates the user, then makes them System Admin.
- Existing email: does NOT touch the password; only makes that user System Admin.

"Make System Admin" = create the "System Admin" role if it doesn't exist yet,
give that role exactly SYSTEM_ADMIN_PERMISSIONS (app/roles/permissions.py; re-run after
changing that list), and give the user a membership with that role and no company.
"""

import re
from getpass import getpass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.companies import models as _companies_models  # noqa: F401  (registers the table)
from app.core.database import SessionLocal
from app.core.security import hash_password
from app.memberships.models import Membership
from app.roles.models import Role, RoleLevel, RolePermission
from app.roles.permissions import SYSTEM_ADMIN_PERMISSIONS
from app.users.models import User

MIN_PASSWORD_LENGTH = 8
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SYSTEM_ADMIN_ROLE = "System Admin"


def create_user(db: Session, first_name: str, last_name: str, email: str, password: str) -> User:
    """Check the details, then save a new user with a hashed password.

    Raises ValueError with a readable message if something is wrong.
    """
    first_name = first_name.strip()
    last_name = last_name.strip()
    email = email.strip().lower()

    if not first_name or not last_name:
        raise ValueError("First name and last name are required.")
    if not EMAIL_PATTERN.match(email):
        raise ValueError(f"'{email}' does not look like a valid email.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if db.scalar(select(User).where(User.email == email)):
        raise ValueError(f"A user with the email '{email}' already exists.")

    user = User(
        first_name=first_name,
        last_name=last_name,
        email=email,
        password_hash=hash_password(password),
    )
    db.add(user)
    db.flush()
    return user


def make_system_admin(db: Session, user: User) -> Membership:
    """Give the user the System Admin role (no company). Safe to re-run.

    The role ends up with exactly SYSTEM_ADMIN_PERMISSIONS: missing ones are added,
    extra ones removed.

    Raises ValueError if the user already has another system/platform role.
    """
    role = db.scalar(select(Role).where(Role.name == SYSTEM_ADMIN_ROLE))
    if role is None:
        role = Role(name=SYSTEM_ADMIN_ROLE, level=RoleLevel.SYSTEM)
        db.add(role)
    wanted = {p.value for p in SYSTEM_ADMIN_PERMISSIONS}
    for extra in [rp for rp in role.permissions if rp.permission not in wanted]:
        role.permissions.remove(extra)
    missing = wanted - set(role.permission_names)
    role.permissions.extend(RolePermission(permission=p) for p in sorted(missing))
    db.flush()

    membership = db.scalar(
        select(Membership).where(Membership.user_id == user.id, Membership.company_id.is_(None))
    )
    if membership is None:
        membership = Membership(user_id=user.id, company_id=None, role_id=role.id)
        db.add(membership)
    elif membership.role_id != role.id:
        raise ValueError(f"{user.email} already has the role '{membership.role.name}'.")
    membership.is_active = True
    db.flush()
    return membership


def main() -> None:
    email = input("Email: ").strip().lower()

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        try:
            if user is None:
                first_name = input("First name: ")
                last_name = input("Last name: ")
                password = getpass("Password: ")  # hidden while typing
                if getpass("Password again: ") != password:
                    print("❌ The two passwords don't match.")
                    raise SystemExit(1)
                user = create_user(db, first_name, last_name, email, password)
                print(f"✅ User created: {user.full_name} <{user.email}>")
            else:
                print(f"ℹ️  {user.email} already exists. The password stays the same.")
            make_system_admin(db, user)
        except ValueError as error:
            print(f"❌ {error}")
            raise SystemExit(1) from None
        db.commit()
        print(f"✅ {user.email} is a System Admin.")


if __name__ == "__main__":
    main()
