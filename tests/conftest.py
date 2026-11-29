"""Shared test setup.

Tests use a separate database (pvc_test) so they never touch your dev data.
Before the tests run, the tables are rebuilt from the models in app/.
"""

import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://pvc:pvc@localhost:5432/pvc_test")
os.environ.setdefault("ENVIRONMENT", "test")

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
