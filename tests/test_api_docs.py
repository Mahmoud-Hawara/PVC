"""Every endpoint must be documented, so new endpoints can't skip it."""

import pytest

from app.main import app

SCHEMA = app.openapi()
OPERATIONS = [
    (path, method, operation)
    for path, methods in SCHEMA["paths"].items()
    if not path.startswith("/test-")
    for method, operation in methods.items()
]


@pytest.mark.parametrize(("path", "method", "operation"), OPERATIONS)
def test_every_endpoint_has_a_title_a_description_and_who_can_call_it(path, method, operation):
    assert operation.get("summary"), f"{method.upper()} {path} has no summary"
    assert operation.get("tags"), f"{method.upper()} {path} has no tag"
    assert "**Who can call it:**" in operation["description"]
    # More than just the access line:
    assert len(operation["description"].split("\n\n", 1)) == 2, f"{method.upper()} {path}"


def test_who_can_call_it_comes_from_the_guard():
    assert SCHEMA["paths"]["/auth/login"]["post"]["x-access"] == "anyone, no login needed"
    assert SCHEMA["paths"]["/users/me"]["get"]["x-access"] == "any logged-in user"
    assert SCHEMA["paths"]["/system/roles"]["post"]["x-access"] == (
        "**system** roles with the permission `roles.create`"
    )


def test_guarded_endpoints_document_401_and_403():
    responses = SCHEMA["paths"]["/system/roles"]["post"]["responses"]
    assert {"401", "403", "400", "409", "201"} <= set(responses)
