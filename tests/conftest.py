"""Shared test setup.

Tests use a separate database (TEST_DATABASE_URL in .env) so they never touch your dev data.
Before the tests run, the tables are rebuilt from the models in app/.
"""

import os

from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url


class TestSettings(BaseSettings):
    """Reads TEST_DATABASE_URL from .env (or from the environment)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    test_database_url: str


test_database_url = TestSettings().test_database_url

# Safety check: the tests wipe the whole database, so only run them on a database
# whose name ends with "_test". This protects your real data from a typo in .env.
database_name = make_url(test_database_url).database or ""
if not database_name.endswith("_test"):
    raise RuntimeError(
        f"TEST_DATABASE_URL points to '{database_name}'. The tests delete everything in it, "
        "so its name must end with '_test' (for example 'pvc_test')."
    )

# The app reads DATABASE_URL, so point it at the test database before the app is imported.
os.environ["DATABASE_URL"] = test_database_url
os.environ["ENVIRONMENT"] = "test"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.users import models as _users_models  # noqa: E402, F401  (registers the table)


@pytest.fixture(scope="session", autouse=True)
def fresh_tables():
    """Drop everything in pvc_test and recreate the tables from the models."""
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
    Base.metadata.create_all(engine)


@pytest.fixture
def db():
    """A database session whose changes are rolled back after each test."""
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    yield session
    session.close()
    transaction.rollback()
    connection.close()


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)
