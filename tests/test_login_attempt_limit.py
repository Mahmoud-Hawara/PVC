"""Brute-force protection: limits on wrong logins per email+IP (5) and per IP (50)."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.auth.models import RequestAttempt
from app.users.create_admin import create_user

PASSWORD = "secret-password"
EMAIL = "mahmoud@example.com"
TEST_IP = "testclient"  # the IP address FastAPI's TestClient reports


@pytest.fixture
def user(db):
    return create_user(db, "Mahmoud", "Hawara", EMAIL, PASSWORD)


def login(client, email=EMAIL, password=PASSWORD):
    return client.post("/auth/login", json={"email": email, "password": password})


def fail(client, times, email=EMAIL):
    for _ in range(times):
        assert login(client, email=email, password="wrong-password").status_code == 401


def test_sixth_try_is_blocked_even_with_the_right_password(client, user):
    fail(client, 5)

    response = login(client)

    assert response.status_code == 429
    assert "Try again in 15 minute(s)" in response.json()["detail"]
    assert 890 <= int(response.headers["Retry-After"]) <= 900  # about 15 minutes, in seconds


def test_four_wrong_tries_are_still_allowed(client, user):
    fail(client, 4)
    assert login(client).status_code == 200


def test_failures_older_than_15_minutes_do_not_count(client, db, user):
    old = datetime.now(UTC) - timedelta(minutes=16)
    db.add_all([RequestAttempt(email=EMAIL, ip_address=TEST_IP, created_at=old) for _ in range(5)])
    db.flush()

    assert login(client).status_code == 200


def test_remaining_time_counts_from_the_oldest_recent_failure(client, db, user):
    ten_minutes_ago = datetime.now(UTC) - timedelta(minutes=10)
    db.add_all(
        [
            RequestAttempt(email=EMAIL, ip_address=TEST_IP, created_at=ten_minutes_ago)
            for _ in range(5)
        ]
    )
    db.flush()

    response = login(client)

    assert response.status_code == 429
    assert 290 <= int(response.headers["Retry-After"]) <= 300  # about 5 minutes left


def test_a_successful_login_resets_the_count_but_keeps_the_history(client, db, user):
    fail(client, 4)
    assert login(client).status_code == 200
    fail(client, 4)  # 8 failures in 15 minutes, but only 4 since the last successful login

    assert login(client).status_code == 200
    kept = db.scalar(
        select(func.count()).select_from(RequestAttempt).where(RequestAttempt.email == EMAIL)
    )
    assert kept == 8


def test_another_email_is_not_affected(client, db, user):
    create_user(db, "Sara", "Ali", "sara@example.com", PASSWORD)
    fail(client, 5)

    assert login(client, email="sara@example.com").status_code == 200


def test_unknown_emails_get_blocked_the_same_way(client, user):
    fail(client, 5, email="nobody@example.com")

    assert login(client, email="nobody@example.com").status_code == 429


def test_failures_from_another_ip_do_not_block_this_one(client, db, user):
    # Someone elsewhere typed wrong passwords for this email: the real user isn't locked out.
    now = datetime.now(UTC)
    db.add_all(
        [RequestAttempt(email=EMAIL, ip_address="203.0.113.9", created_at=now) for _ in range(5)]
    )
    db.flush()

    assert login(client).status_code == 200


def test_too_many_failures_from_one_ip_block_every_email(client, db, user):
    now = datetime.now(UTC)
    db.add_all(
        [
            RequestAttempt(email=f"guess{i}@example.com", ip_address=TEST_IP, created_at=now)
            for i in range(50)
        ]
    )
    db.flush()

    assert login(client).status_code == 429
