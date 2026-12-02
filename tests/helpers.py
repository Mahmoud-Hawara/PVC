"""Small helpers shared by the roles tests: make people, roles, companies, and log in."""

from app.companies.models import Company
from app.memberships.models import Membership
from app.roles.models import Role, RolePermission
from app.users.create_admin import create_user

PASSWORD = "secret-password"


def make_user(db, email):
    return create_user(db, "Test", "User", email, PASSWORD)


def make_role(db, name, level, permissions=()):
    role = Role(
        name=name, level=level, permissions=[RolePermission(permission=p) for p in permissions]
    )
    db.add(role)
    db.flush()
    return role


def make_company(db, name="Company A", is_active=True):
    company = Company(name=name, is_active=is_active)
    db.add(company)
    db.flush()
    return company


def add_membership(db, user, role, company=None, is_active=True):
    membership = Membership(
        user_id=user.id,
        role_id=role.id,
        company_id=company.id if company else None,
        is_active=is_active,
    )
    db.add(membership)
    db.flush()
    return membership


def auth_header(client, email):
    response = client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}
