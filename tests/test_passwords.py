"""Forgot password, reset password, and change password (with their rate limits)."""

import re
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.auth.models import AttemptAction, PasswordResetToken, RefreshToken, RequestAttempt
from app.core import email as email_module
from app.core.security import hash_refresh_token
from app.users.create_admin import create_user

EMAIL = "sara@example.com"
PASSWORD = "old-password"
NEW_PASSWORD = "new-password-123"
TEST_IP = "testclient"  # the IP address FastAPI's TestClient reports


@pytest.fixture(autouse=True)
def empty_outbox():
    email_module.outbox.clear()
    yield
    email_module.outbox.clear()


@pytest.fixture
def sara(db):
    return create_user(db, "Sara", "Ali", EMAIL, PASSWORD)


def login(client, password=PASSWORD):
    return client.post("/auth/login", json={"email": EMAIL, "password": password})


def forgot(client, email=EMAIL):
    return client.post("/auth/forgot-password", json={"email": email})


def token_from_last_email() -> str:
    match = re.search(r"reset-password\?token=(\S+)", email_module.outbox[-1].body)
    assert match is not None
    return match.group(1)


def reset(client, token, new_password=NEW_PASSWORD):
    return client.post("/auth/reset-password", json={"token": token, "new_password": new_password})


def change(client, access_token, current=PASSWORD, new=NEW_PASSWORD):
    return client.put(
        "/users/me/password",
        json={"current_password": current, "new_password": new},
        headers={"Authorization": f"Bearer {access_token}"},
    )


# --- forgot password ---
def test_forgot_password_emails_a_reset_link(client, sara):
    response = forgot(client, "  SARA@example.com ")

    assert response.status_code == 202
    assert len(email_module.outbox) == 1
    sent = email_module.outbox[0]
    assert sent.to == EMAIL
    assert "http://localhost:3000/reset-password?token=" in sent.body


def test_unknown_email_gets_the_same_answer_and_no_email(client, sara):
    known = forgot(client)
    unknown = forgot(client, "nobody@example.com")

    assert unknown.status_code == known.status_code == 202
    assert unknown.json() == known.json()
    assert len(email_module.outbox) == 1  # only Sara's


def test_deactivated_user_gets_no_email(client, db, sara):
    sara.is_active = False
    db.flush()

    assert forgot(client).status_code == 202
    assert email_module.outbox == []


def test_only_the_hash_of_the_token_is_saved(client, db, sara):
    forgot(client)
    token = token_from_last_email()

    row = db.scalar(select(PasswordResetToken))
    assert row.token_hash == hash_refresh_token(token)
    assert token not in row.token_hash


def test_fourth_email_in_an_hour_is_quietly_not_sent(client, sara):
    for _ in range(4):
        assert forgot(client).status_code == 202

    assert len(email_module.outbox) == 3


def test_ip_is_blocked_after_20_requests_in_a_day(client, db, sara):
    hours_ago = datetime.now(UTC) - timedelta(hours=10)
    db.add_all(
        RequestAttempt(
            action=AttemptAction.FORGOT_PASSWORD,
            email=f"x{i}@example.com",
            ip_address=TEST_IP,
            created_at=hours_ago,
        )
        for i in range(20)
    )
    db.flush()

    response = forgot(client)

    assert response.status_code == 429
    assert "hour(s)" in response.json()["detail"]
    assert int(response.headers["Retry-After"]) > 13 * 3600  # about 14 hours left
    assert email_module.outbox == []


def test_requests_older_than_a_day_do_not_count(client, db, sara):
    two_days_ago = datetime.now(UTC) - timedelta(days=2)
    db.add_all(
        RequestAttempt(
            action=AttemptAction.FORGOT_PASSWORD,
            email="x@example.com",
            ip_address=TEST_IP,
            created_at=two_days_ago,
        )
        for _ in range(20)
    )
    db.flush()

    assert forgot(client).status_code == 202
    assert len(email_module.outbox) == 1


# --- reset password ---
def test_reset_sets_the_new_password(client, sara):
    forgot(client)

    assert reset(client, token_from_last_email()).status_code == 204
    assert login(client, NEW_PASSWORD).status_code == 200
    assert login(client, PASSWORD).status_code == 401


def test_reset_logs_out_every_device(client, db, sara):
    phone = login(client).json()["access_token"]
    laptop = login(client).json()["access_token"]
    forgot(client)

    reset(client, token_from_last_email())

    for access_token in (phone, laptop):
        headers = {"Authorization": f"Bearer {access_token}"}
        assert client.get("/users/me", headers=headers).status_code == 401
    open_sessions = db.scalar(
        select(func.count()).select_from(RefreshToken).where(RefreshToken.revoked_at.is_(None))
    )
    assert open_sessions == 0


def test_a_link_works_only_once(client, sara):
    forgot(client)
    token = token_from_last_email()

    assert reset(client, token).status_code == 204
    response = reset(client, token, "another-password")
    assert response.status_code == 400
    assert response.json() == {"detail": "This link is invalid or expired"}


def test_an_expired_link_fails(client, db, sara):
    forgot(client)
    token = token_from_last_email()
    row = db.scalar(select(PasswordResetToken))
    row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.flush()

    assert reset(client, token).status_code == 400


def test_a_made_up_link_fails(client, sara):
    assert reset(client, "made-up-token").status_code == 400


def test_new_password_must_have_8_characters(client, sara):
    forgot(client)

    assert reset(client, token_from_last_email(), "short").status_code == 422


def test_sixth_try_is_blocked_after_5_wrong_links(client, sara):
    for _ in range(5):
        assert reset(client, "made-up-token").status_code == 400

    forgot(client)
    response = reset(client, token_from_last_email())  # even a real link is blocked now
    assert response.status_code == 429
    assert "Try again in 15 minute(s)" in response.json()["detail"]


def test_wrong_links_are_saved_without_an_email(client, db, sara):
    forgot(client)
    token = token_from_last_email()
    reset(client, token)
    reset(client, token)  # used link: we know it's Sara's, but still save no email
    reset(client, "made-up-token")

    rows = db.scalars(
        select(RequestAttempt).where(RequestAttempt.action == AttemptAction.RESET_PASSWORD)
    ).all()
    assert len(rows) == 2
    assert all(row.email is None and row.ip_address == TEST_IP for row in rows)


def test_successful_resets_do_not_count_toward_the_limit(client, db, sara):
    for _ in range(6):
        forgot(client)
        assert reset(client, token_from_last_email()).status_code == 204
        email_module.outbox.clear()
        db.execute(  # let Sara ask again: only the email limit would stop her
            RequestAttempt.__table__.delete().where(
                RequestAttempt.action == AttemptAction.FORGOT_PASSWORD
            )
        )


# --- change password ---
def test_change_password_sets_the_new_one(client, sara):
    access_token = login(client).json()["access_token"]

    assert change(client, access_token).status_code == 204
    assert login(client, NEW_PASSWORD).status_code == 200
    assert login(client, PASSWORD).status_code == 401


def test_change_password_logs_out_every_device_including_this_one(client, sara):
    phone = login(client).json()["access_token"]
    laptop = login(client).json()["access_token"]

    change(client, laptop)

    for access_token in (phone, laptop):
        headers = {"Authorization": f"Bearer {access_token}"}
        assert client.get("/users/me", headers=headers).status_code == 401


def test_wrong_current_password_fails(client, sara):
    access_token = login(client).json()["access_token"]

    response = change(client, access_token, current="wrong-password")

    assert response.status_code == 400
    assert response.json() == {"detail": "Current password is incorrect"}
    assert login(client).status_code == 200  # password unchanged


def test_change_password_needs_login(client, sara):
    response = client.put(
        "/users/me/password", json={"current_password": PASSWORD, "new_password": NEW_PASSWORD}
    )
    assert response.status_code == 401


def test_change_password_new_one_must_have_8_characters(client, sara):
    access_token = login(client).json()["access_token"]

    assert change(client, access_token, new="short").status_code == 422


def test_sixth_try_is_blocked_after_5_wrong_current_passwords(client, sara):
    access_token = login(client).json()["access_token"]
    for _ in range(5):
        assert change(client, access_token, current="wrong-password").status_code == 400

    response = change(client, access_token)  # even the right password is blocked now

    assert response.status_code == 429
    assert "Try again in 15 minute(s)" in response.json()["detail"]
