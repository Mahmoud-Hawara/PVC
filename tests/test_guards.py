"""The guards. No real endpoint uses the platform and company guards yet,
so this file adds small test-only endpoints to call them."""

from typing import Annotated

import pytest
from fastapi import APIRouter, Depends

from app.auth.dependencies import Caller, CompanyGuard, PlatformGuard, SystemGuard
from app.main import app
from app.roles.permissions import Permission
from tests.helpers import add_membership, auth_header, make_company, make_role, make_user

guards_router = APIRouter(prefix="/test-guards")


@guards_router.get("/system")
def system_only(caller: Annotated[Caller, Depends(SystemGuard(Permission.ROLES_CREATE))]):
    return {"role": caller.membership.role.name}


@guards_router.get("/platform-view")
def platform_view(
    caller: Annotated[Caller, Depends(PlatformGuard(Permission.COMPANIES_READ))],
):
    return {"role": caller.membership.role.name}


@guards_router.get("/platform-create")
def platform_create(caller: Annotated[Caller, Depends(PlatformGuard(Permission.COMPANIES_CREATE))]):
    return {"role": caller.membership.role.name}


@guards_router.get("/company-view")
def company_view(caller: Annotated[Caller, Depends(CompanyGuard(Permission.COMPANIES_READ))]):
    return {"company": caller.membership.company.name}


app.include_router(guards_router)


@pytest.fixture
def people(db):
    """Mahmoud = System Admin (has every permission), Omar = CEO,
    Sara = in Company A (with permission) and B (without)."""
    company_a = make_company(db, "Company A")
    company_b = make_company(db, "Company B")
    mahmoud = make_user(db, "mahmoud@example.com")
    omar = make_user(db, "omar@example.com")
    sara = make_user(db, "sara@example.com")
    add_membership(db, mahmoud, make_role(db, "System Admin", "system", list(Permission)))
    add_membership(
        db, omar, make_role(db, "CEO", "platform", ["companies.read", "companies.create"])
    )
    add_membership(db, sara, make_role(db, "Viewer", "company", ["companies.read"]), company_a)
    add_membership(db, sara, make_role(db, "Nobody", "company"), company_b)
    return {"a": company_a, "b": company_b}


def get(client, path, email, company=None):
    headers = auth_header(client, email)
    if company is not None:
        headers["X-Company-Id"] = str(company.id)
    return client.get(f"/test-guards/{path}", headers=headers)


def test_not_logged_in_gets_401(client):
    assert client.get("/test-guards/system").status_code == 401


# --- system guard ---
def test_system_admin_passes_system_guard(client, people):
    assert get(client, "system", "mahmoud@example.com").status_code == 200


def test_ceo_and_company_people_fail_system_guard(client, people):
    assert get(client, "system", "omar@example.com").status_code == 403
    assert get(client, "system", "sara@example.com").status_code == 403


# --- platform guard ---
def test_ceo_with_permission_passes_platform_guard(client, people):
    assert get(client, "platform-view", "omar@example.com").status_code == 200
    assert get(client, "platform-create", "omar@example.com").status_code == 200


def test_system_role_without_the_permission_fails(client, db, people):
    dev = make_user(db, "dev@example.com")
    add_membership(db, dev, make_role(db, "Junior Dev", "system", ["roles.read"]))
    assert get(client, "system", "dev@example.com").status_code == 403


def test_system_admin_is_blocked_on_platform_endpoints_even_with_the_permission(client, people):
    assert get(client, "platform-view", "mahmoud@example.com").status_code == 403
    assert get(client, "platform-create", "mahmoud@example.com").status_code == 403


def test_company_people_fail_platform_guard(client, people):
    assert get(client, "platform-view", "sara@example.com").status_code == 403


def test_platform_role_without_the_permission_fails(client, db, people):
    staff = make_user(db, "staff@example.com")
    add_membership(db, staff, make_role(db, "CEO Staff", "platform", ["companies.read"]))
    assert get(client, "platform-view", "staff@example.com").status_code == 200
    assert get(client, "platform-create", "staff@example.com").status_code == 403


# --- company guard ---
def test_member_with_permission_passes_company_guard(client, people):
    response = get(client, "company-view", "sara@example.com", people["a"])
    assert response.status_code == 200
    assert response.json() == {"company": "Company A"}


def test_member_without_permission_fails(client, people):
    assert get(client, "company-view", "sara@example.com", people["b"]).status_code == 403


def test_missing_company_header_gets_400(client, people):
    assert get(client, "company-view", "sara@example.com").status_code == 400


def test_non_member_fails_even_system_admin(client, people):
    assert get(client, "company-view", "mahmoud@example.com", people["a"]).status_code == 403
    assert get(client, "company-view", "omar@example.com", people["a"]).status_code == 403


def test_removed_member_fails(client, db, people):
    nour = make_user(db, "nour@example.com")
    viewer = make_role(db, "Viewer 2", "company", ["companies.read"])
    add_membership(db, nour, viewer, people["a"], is_active=False)
    assert get(client, "company-view", "nour@example.com", people["a"]).status_code == 403


def test_suspended_company_fails(client, db, people):
    people["a"].is_active = False
    db.flush()
    assert get(client, "company-view", "sara@example.com", people["a"]).status_code == 403


def test_invalid_company_header_gets_400(client, people):
    headers = auth_header(client, "sara@example.com") | {"X-Company-Id": "not-an-id"}
    assert client.get("/test-guards/company-view", headers=headers).status_code == 400


def test_unknown_permission_is_caught_when_the_code_loads():
    with pytest.raises(ValueError, match="Unknown permission"):
        CompanyGuard("parking.typo")
