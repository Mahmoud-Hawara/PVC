"""Database rules for roles and memberships."""

import pytest
from sqlalchemy.exc import IntegrityError

from tests.helpers import add_membership, make_company, make_role, make_user


def test_one_person_can_be_in_two_companies_with_different_roles(db):
    sara = make_user(db, "sara@example.com")
    cashier = make_role(db, "Cashier", "company")
    manager = make_role(db, "Manager", "company")

    add_membership(db, sara, cashier, make_company(db, "Company A"))
    add_membership(db, sara, manager, make_company(db, "Company B"))


def test_same_person_cannot_join_the_same_company_twice(db):
    sara = make_user(db, "sara@example.com")
    cashier = make_role(db, "Cashier", "company")
    company = make_company(db)
    add_membership(db, sara, cashier, company)

    with pytest.raises(IntegrityError):
        add_membership(db, sara, cashier, company)


def test_same_person_cannot_have_two_memberships_without_company(db):
    mahmoud = make_user(db, "mahmoud@example.com")
    admin = make_role(db, "System Admin", "system")
    ceo = make_role(db, "CEO", "platform")
    add_membership(db, mahmoud, admin)

    with pytest.raises(IntegrityError):
        add_membership(db, mahmoud, ceo)


def test_a_role_that_people_have_cannot_be_deleted(db):
    sara = make_user(db, "sara@example.com")
    cashier = make_role(db, "Cashier", "company")
    add_membership(db, sara, cashier, make_company(db))

    with pytest.raises(IntegrityError):
        db.delete(cashier)
        db.flush()


def test_role_level_must_be_known(db):
    with pytest.raises(IntegrityError):
        make_role(db, "Strange", "galaxy")


def test_role_names_are_unique(db):
    make_role(db, "Cashier", "company")
    with pytest.raises(IntegrityError):
        make_role(db, "Cashier", "company")
