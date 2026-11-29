"""Checks the script that creates the first user from the terminal."""

import pytest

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
