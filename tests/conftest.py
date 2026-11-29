"""Shared test setup. Tests use a separate database (pvc_test) so they never touch your dev data."""

import os

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://pvc:pvc@localhost:5432/pvc_test")
os.environ.setdefault("ENVIRONMENT", "test")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)
