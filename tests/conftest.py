"""Shared test setup.

Tests use a separate database (pvc_test) so they never touch your dev data.
Before the tests run, the tables are rebuilt from the SQL files in sql/,
the same files you run by hand, so the tests also prove those files work.
"""

import os
from pathlib import Path

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://pvc:pvc@localhost:5432/pvc_test")
os.environ.setdefault("ENVIRONMENT", "test")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.core.database import engine  # noqa: E402
from app.main import app  # noqa: E402

SQL_DIR = Path(__file__).resolve().parent.parent / "sql"


@pytest.fixture(scope="session", autouse=True)
def fresh_tables():
    """Drop everything in pvc_test and recreate the tables from sql/*.sql."""
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
        for sql_file in sorted(SQL_DIR.glob("*.sql")):
            conn.exec_driver_sql(sql_file.read_text())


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
