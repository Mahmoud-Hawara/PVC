"""Checks that the users table (sql/001_create_users.sql) and the User model agree,
and that the database itself rejects bad data."""

import pytest
from sqlalchemy.exc import IntegrityError

from app.users.models import User


def make_user(**overrides) -> User:
    data = {
        "first_name": "Ahmed",
        "last_name": "Ali",
        "email": "ahmed@example.com",
        "password_hash": "not-a-real-hash",
    }
    data.update(overrides)
    return User(**data)


def test_new_user_gets_id_defaults_and_timestamps(db):
    user = make_user()
    db.add(user)
    db.flush()
    db.refresh(user)

    assert user.id is not None
    assert user.is_active is True
    assert user.phone is None
    assert user.image_url is None
    assert user.last_login_at is None
    assert user.created_at is not None
    assert user.updated_at is not None
    assert user.full_name == "Ahmed Ali"


def test_two_users_cannot_share_an_email(db):
    db.add(make_user())
    db.flush()
    db.add(make_user(first_name="Other"))
    with pytest.raises(IntegrityError):
        db.flush()


def test_database_rejects_uppercase_email(db):
    db.add(make_user(email="Ahmed@Example.com"))
    with pytest.raises(IntegrityError):
        db.flush()


def test_phone_in_international_format_is_accepted(db):
    user = make_user(phone="+201012345678")
    db.add(user)
    db.flush()
    assert user.phone == "+201012345678"


def test_database_rejects_local_phone_format(db):
    db.add(make_user(phone="01012345678"))
    with pytest.raises(IntegrityError):
        db.flush()


def test_two_users_cannot_share_a_phone(db):
    db.add(make_user(phone="+201012345678"))
    db.flush()
    db.add(make_user(email="sara@example.com", phone="+201012345678"))
    with pytest.raises(IntegrityError):
        db.flush()
