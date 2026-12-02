"""System endpoints for roles and permissions, and GET /users/me/memberships."""

import pytest

from app.roles.permissions import DESCRIPTIONS, Permission
from tests.helpers import add_membership, auth_header, make_company, make_role, make_user


@pytest.fixture
def admin_headers(client, db):
    mahmoud = make_user(db, "mahmoud@example.com")
    add_membership(db, mahmoud, make_role(db, "System Admin", "system", list(Permission)))
    return auth_header(client, "mahmoud@example.com")


def test_list_permissions(client, admin_headers):
    response = client.get("/system/permissions", headers=admin_headers)

    assert response.status_code == 200
    assert {p["name"] for p in response.json()} == {p.value for p in Permission}


def test_permissions_are_grouped_by_resource(client, admin_headers):
    body = client.get("/system/permissions", headers=admin_headers).json()

    roles_create = next(p for p in body if p["name"] == "roles.create")
    assert roles_create["resource"] == "roles"
    assert roles_create["action"] == "create"


def test_every_permission_has_a_description():
    assert set(DESCRIPTIONS) == set(Permission)


def test_every_permission_follows_the_naming_rule():
    for permission in Permission:
        resource, action = permission.value.split(".")
        assert resource and action == action.lower()


def test_create_and_list_a_role(client, admin_headers):
    response = client.post(
        "/system/roles",
        json={"name": "CEO", "level": "platform", "permissions": ["companies.read"]},
        headers=admin_headers,
    )
    assert response.status_code == 201
    assert response.json()["permissions"] == ["companies.read"]

    names = [r["name"] for r in client.get("/system/roles", headers=admin_headers).json()]
    assert "CEO" in names


def test_unknown_permission_is_refused(client, admin_headers):
    response = client.post(
        "/system/roles",
        json={"name": "Cashier", "level": "company", "permissions": ["made.up"]},
        headers=admin_headers,
    )
    assert response.status_code == 400
    assert "made.up" in response.json()["detail"]


def test_duplicate_role_name_is_refused(client, admin_headers):
    body = {"name": "Cashier", "level": "company", "permissions": []}
    client.post("/system/roles", json=body, headers=admin_headers)

    assert client.post("/system/roles", json=body, headers=admin_headers).status_code == 409


def test_system_roles_cannot_be_created_from_the_api(client, admin_headers):
    response = client.post(
        "/system/roles", json={"name": "Root", "level": "system"}, headers=admin_headers
    )
    assert response.status_code == 422


def test_non_system_user_cannot_use_system_endpoints(client, db):
    omar = make_user(db, "omar@example.com")
    add_membership(db, omar, make_role(db, "CEO", "platform", ["companies.read"]))
    headers = auth_header(client, "omar@example.com")

    assert client.get("/system/roles", headers=headers).status_code == 403
    assert client.get("/system/permissions", headers=headers).status_code == 403


def test_my_memberships_lists_only_places_i_can_work(client, db):
    sara = make_user(db, "sara@example.com")
    cashier = make_role(db, "Cashier", "company")
    add_membership(db, sara, cashier, make_company(db, "Company A"))
    add_membership(db, sara, cashier, make_company(db, "Suspended Co", is_active=False))
    add_membership(db, sara, cashier, make_company(db, "Left Co"), is_active=False)

    response = client.get("/users/me/memberships", headers=auth_header(client, "sara@example.com"))

    assert response.status_code == 200
    body = response.json()
    assert len(body) == 1
    assert body[0]["company"]["name"] == "Company A"
    assert body[0]["role"] == {"id": str(cashier.id), "name": "Cashier", "level": "company"}


def test_system_admin_membership_has_no_company(client, admin_headers):
    body = client.get("/users/me/memberships", headers=admin_headers).json()

    assert body[0]["company"] is None
    assert body[0]["role"]["level"] == "system"
