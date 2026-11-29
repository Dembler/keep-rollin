"""Generated contract smoke on a disposable, migrated PostgreSQL database."""

import asyncio
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
import schemathesis
from hypothesis import HealthCheck, Phase, given, settings
from hypothesis import strategies as st
from hypothesis.strategies import DataObject
from pydantic import SecretStr
from schemathesis.checks import (
    content_type_conformance,
    response_schema_conformance,
    status_code_conformance,
)

from app.config import Settings
from app.db import create_engine, create_session_factory
from app.main import create_app
from src.domain.value_objects.limits import MAX_DATABASE_INT32
from src.infrastructure.postgres.models.lot_price_tier_record import LotPriceTierRecord
from src.infrastructure.postgres.models.lot_variant_record import LotVariantRecord
from tests.api.test_admin_calendar_api import (
    DATABASE_URL,
    SeededCalendarAPI,
    cleanup_calendar,
    client_for,
    login,
    seed_calendar,
)

pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="PostgreSQL integration test")
CONTRACT = json.loads(
    (Path(__file__).parents[3] / "contract" / "openapi.json").read_text(encoding="utf-8")
)
SCHEMA = schemathesis.openapi.from_dict(CONTRACT)
OPERATIONS = [
    (path, method)
    for path, operations in CONTRACT["paths"].items()
    for method in operations
    if method in {"get", "post", "patch", "put", "delete"}
]

STAFF_PATHS = (
    "/api/v1/admin/analytics",
    "/api/v1/admin/calendar",
    "/api/v1/admin/rentals",
    "/api/v1/admin/schedule",
    "/api/v1/admin/tickets",
    "/api/v1/admin/verification-requests",
)

# The generated requests have independent inputs, without an earlier call to
# create IDs, upload images, issue challenges or start a refresh session.
GENERATED_PROBLEMS = {
    401: {"token_invalid"},
    403: {"forbidden_role"},
    404: {"not_found"},
    422: {"validation_error", "upload_invalid"},
}
GENERATED_OPERATION_PROBLEMS = {
    ("/api/v1/admin/categories", "post", 409): "slug_taken",
    ("/api/v1/admin/settings", "patch", 409): "stale_version",
    ("/api/v1/auth/password/change", "post", 401): "invalid_credentials",
    ("/api/v1/files", "post", 400): "validation_error",
    ("/api/v1/files", "post", 413): "payload_too_large",
}


@pytest.fixture(scope="module")
def tenant() -> Iterator[SeededCalendarAPI]:
    data = seed_calendar()

    async def add_catalog_price() -> None:
        assert DATABASE_URL is not None
        engine = create_engine(DATABASE_URL)
        try:
            async with create_session_factory(engine).begin() as session:
                session.add(
                    LotVariantRecord(
                        id=uuid4(),
                        tenant_id=data.tenant_a,
                        lot_id=data.lot_a_id,
                        battery_count=0,
                        price_tiers=[
                            LotPriceTierRecord(
                                id=uuid4(),
                                tenant_id=data.tenant_a,
                                min_units=1,
                                price_per_unit_minor=2000,
                            )
                        ],
                    )
                )
        finally:
            await engine.dispose()

    try:
        asyncio.run(add_catalog_price())
        yield data
    finally:
        cleanup_calendar((data.tenant_a, data.tenant_b))


@pytest.fixture(scope="module")
def tokens(tenant: SeededCalendarAPI) -> dict[str, SecretStr]:
    # TOTP is one-use. Keep the issued test tokens while creating fresh clients
    # for each generated case so no refresh cookies or rate buckets carry over.
    with client_for(tenant.domain_a) as client:
        return {
            "owner": SecretStr(login(client, tenant.owner_a_email)),
            "admin": SecretStr(login(client, tenant.admin_a_email)),
            "user": SecretStr(login(client, tenant.user_a_email)),
        }


def write_payload(kwargs: dict[str, Any]) -> None:
    # Requests serializes raw application bodies as `data`; HTTPX uses `content`.
    body = kwargs.get("data")
    if isinstance(body, (bytes, str)):
        kwargs["content"] = kwargs.pop("data")


def test_committed_openapi_matches_fastapi() -> None:
    assert create_app(Settings(_env_file=None, app_env="test")).openapi() == CONTRACT


def test_versions_outside_postgres_range_return_a_problem(
    tenant: SeededCalendarAPI, tokens: dict[str, SecretStr]
) -> None:
    cases = (
        ("PATCH", f"/admin/categories/{tenant.category_a_id}", {"name": "Adjusted name"}),
        (
            "PUT",
            f"/admin/categories/{tenant.category_a_id}/characteristics",
            {"items": [{"code": "model", "name": "Model", "type": "text"}]},
        ),
        ("PATCH", f"/admin/lots/{tenant.lot_a_id}", {"name": "Adjusted name"}),
        ("PATCH", "/admin/settings", {"primary_color": "#123456"}),
    )
    with client_for(tenant.domain_a) as client:
        for method, path, body in cases:
            response = client.request(
                method,
                f"/api/v1{path}",
                headers={"Authorization": f"Bearer {tokens['owner'].get_secret_value()}"},
                json=body | {"version": MAX_DATABASE_INT32 + 1},
            )
            assert response.status_code == 422, path
            assert "version" in response.json()["fields"], path


def test_malformed_timezone_returns_a_problem(
    tenant: SeededCalendarAPI, tokens: dict[str, SecretStr]
) -> None:
    with client_for(tenant.domain_a) as client:
        response = client.patch(
            "/api/v1/admin/settings",
            headers={"Authorization": f"Bearer {tokens['owner'].get_secret_value()}"},
            json={"timezone": "\x10\U000e98a0\xab\U000aef22", "version": 1},
        )
    assert response.status_code == 422
    assert "timezone" in response.json()["fields"]


@pytest.mark.parametrize(("path", "method"), OPERATIONS)
@given(samples=st.data())
@settings(
    max_examples=2,
    deadline=None,
    derandomize=True,
    phases=[Phase.generate],
    suppress_health_check=[HealthCheck.too_slow],
)
def test_generated_contract(
    path: str,
    method: str,
    tenant: SeededCalendarAPI,
    tokens: dict[str, SecretStr],
    samples: DataObject,
) -> None:
    operation = SCHEMA[path][method]
    case = samples.draw(operation.as_strategy(), label=f"{method} {path}")
    with client_for(tenant.domain_a) as client:
        bearer = None
        if path.startswith(STAFF_PATHS):
            bearer = tokens["admin"]
        elif path.startswith("/api/v1/admin"):
            bearer = tokens["owner"]
        elif path.startswith("/api/v1/me") or path in (
            "/api/v1/rentals",
            "/api/v1/auth/session",
            "/api/v1/auth/password/change",
            "/api/v1/files",
        ):
            bearer = tokens["user"]
        headers = {"Sec-Fetch-Site": "same-origin", "Origin": f"https://{tenant.domain_a}"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer.get_secret_value()}"
        kwargs = case.as_transport_kwargs(base_url=f"https://{tenant.domain_a}", headers=headers)
        write_payload(kwargs)
        response = client.request(**kwargs)

    assert response.status_code < 500, f"{method} {path} returned {response.status_code}"
    if response.status_code < 400:
        case.validate_response(
            response,
            checks=[status_code_conformance, content_type_conformance, response_schema_conformance],
        )
    else:
        assert response.headers["content-type"].split(";")[0] == "application/problem+json"
        problem = response.json()
        code = problem["code"]
        assert isinstance(code, str)
        assert problem["status"] == response.status_code
        expected = GENERATED_OPERATION_PROBLEMS.get((path, method, response.status_code))
        assert expected == code or code in GENERATED_PROBLEMS.get(response.status_code, set()), (
            f"{method} {path} returned an unexpected problem: {response.status_code} {code}"
        )
        assert problem["type"] == f"urn:keeprollin:error:{code}"
        assert problem["title"] and problem["trace_id"]
