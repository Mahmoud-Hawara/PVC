"""API tests for login, refresh, logout, and /users/me with a token."""

import pytest

from app.users.create_admin import create_user

PASSWORD = "secret-password"


@pytest.fixture
def user(db):
    """A ready, active user saved in the test database."""
    return create_user(db, "Mahmoud", "Hawara", "mahmoud@example.com", PASSWORD)


def login(client, email="mahmoud@example.com", password=PASSWORD, remember_me=False):
    return client.post(
        "/auth/login", json={"email": email, "password": password, "remember_me": remember_me}
    )


def test_login_returns_two_tokens_and_updates_last_login(client, db, user):
    response = login(client)

    assert response.status_code == 200
    body = response.json()
    assert body["access_token"]
    assert body["refresh_token"]
    assert body["token_type"] == "bearer"
    db.refresh(user)
    assert user.last_login_at is not None


def test_login_email_is_not_case_sensitive(client, user):
    assert login(client, email="MAHMOUD@Example.com").status_code == 200


def test_wrong_password_gets_the_generic_message(client, user):
    response = login(client, password="wrong-password")

    assert response.status_code == 401
    assert response.json()["detail"] == "Incorrect email or password"


def test_unknown_email_gets_the_same_generic_message(client, user):
    response = login(client, email="nobody@example.com")

    assert response.status_code == 401
    assert response.json()["detail"] == "Incorrect email or password"


def test_deactivated_user_is_treated_like_a_wrong_password(client, db, user):
    user.is_active = False
    db.flush()

    response = login(client)

    assert response.status_code == 401
    assert response.json()["detail"] == "Incorrect email or password"


def test_users_me_works_with_an_access_token(client, user):
    access_token = login(client).json()["access_token"]

    response = client.get("/users/me", headers={"Authorization": f"Bearer {access_token}"})

    assert response.status_code == 200
    assert response.json()["email"] == "mahmoud@example.com"
    assert "password_hash" not in response.json()


def test_users_me_refuses_no_token_or_a_fake_token(client, user):
    assert client.get("/users/me").status_code == 401
    fake = {"Authorization": "Bearer not-a-real-token"}
    assert client.get("/users/me", headers=fake).status_code == 401


def test_refresh_gives_a_new_pair(client, user):
    old = login(client).json()

    response = client.post("/auth/refresh", json={"refresh_token": old["refresh_token"]})

    assert response.status_code == 200
    new = response.json()
    assert new["refresh_token"] != old["refresh_token"]


def test_reusing_a_refresh_token_cancels_all_sessions(client, user):
    stolen = login(client).json()["refresh_token"]
    # The "hacker" uses the stolen token first and gets a new one.
    hacker_token = client.post("/auth/refresh", json={"refresh_token": stolen}).json()[
        "refresh_token"
    ]

    # The real user's app then tries the same (already used) token.
    reused = client.post("/auth/refresh", json={"refresh_token": stolen})
    assert reused.status_code == 401

    # The hacker's new token was cancelled too.
    assert client.post("/auth/refresh", json={"refresh_token": hacker_token}).status_code == 401


def test_logout_cancels_the_refresh_token(client, user):
    refresh_token = login(client).json()["refresh_token"]

    assert client.post("/auth/logout", json={"refresh_token": refresh_token}).status_code == 204
    after = client.post("/auth/refresh", json={"refresh_token": refresh_token})
    assert after.status_code == 401


def test_logout_stops_the_access_token_right_away(client, user):
    tokens = login(client).json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert client.get("/users/me", headers=headers).status_code == 200

    client.post("/auth/logout", json={"refresh_token": tokens["refresh_token"]})

    assert client.get("/users/me", headers=headers).status_code == 401


def test_refresh_keeps_the_same_session(client, user):
    first = login(client).json()
    second = client.post("/auth/refresh", json={"refresh_token": first["refresh_token"]}).json()
    old_access = {"Authorization": f"Bearer {first['access_token']}"}
    new_access = {"Authorization": f"Bearer {second['access_token']}"}
    assert client.get("/users/me", headers=old_access).status_code == 200
    assert client.get("/users/me", headers=new_access).status_code == 200

    # Logging out with the newest refresh token closes the session for both access tokens.
    client.post("/auth/logout", json={"refresh_token": second["refresh_token"]})

    assert client.get("/users/me", headers=old_access).status_code == 401
    assert client.get("/users/me", headers=new_access).status_code == 401


def test_logout_on_one_device_keeps_the_other_logged_in(client, user):
    laptop = login(client).json()
    phone = login(client).json()

    client.post("/auth/logout", json={"refresh_token": phone["refresh_token"]})

    laptop_headers = {"Authorization": f"Bearer {laptop['access_token']}"}
    phone_headers = {"Authorization": f"Bearer {phone['access_token']}"}
    assert client.get("/users/me", headers=laptop_headers).status_code == 200
    assert client.get("/users/me", headers=phone_headers).status_code == 401
