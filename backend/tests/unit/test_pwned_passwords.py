import asyncio
import hashlib
import os
from collections.abc import AsyncIterator
from uuid import UUID, uuid4

import pytest
from aiohttp import web
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select

from app.config import Settings
from app.db import create_engine, create_session_factory
from app.main import create_app
from app.models import Tenant
from src.domain.entities.user_account import AuthBusyError
from src.domain.policies.password_policy import PasswordCompromisedError, PasswordPolicy
from src.infrastructure.postgres.models.password_reset_token_record import PasswordResetTokenRecord
from src.infrastructure.security import pwned_passwords
from src.infrastructure.security.pwned_passwords import PwnedPasswords

SYNTHETIC_PASSWORD = "Synthetic Example Password for local test: ё"
DIGEST = hashlib.sha1(SYNTHETIC_PASSWORD.encode(), usedforsecurity=False).hexdigest().upper()
DATABASE_URL = os.getenv("DATABASE_URL")
type RangeFixture = tuple[
    dict[str, str], list[tuple[str, str, bytes]], asyncio.Event, asyncio.Event
]


@pytest.fixture
async def range_api(
    monkeypatch: pytest.MonkeyPatch, unused_tcp_port: int
) -> AsyncIterator[RangeFixture]:
    state = {"body": f"{DIGEST[5:]}:2\r\n", "status": "200"}
    observed: list[tuple[str, str, bytes]] = []
    release = asyncio.Event()
    four_requests = asyncio.Event()

    async def lookup(request: web.Request) -> web.Response:
        observed.append(
            (request.raw_path, request.headers.get("Add-Padding", ""), await request.read())
        )
        if len(observed) == 4:
            four_requests.set()
        status = int(state["status"])
        if status == 504:
            await release.wait()
        return web.Response(
            text=state["body"], status=status, headers={"Location": "/should-not-follow"}
        )

    app = web.Application()
    app.router.add_get("/range/{prefix}", lookup)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", unused_tcp_port)
    await site.start()
    monkeypatch.setattr(pwned_passwords, "RANGE_URL", f"http://127.0.0.1:{unused_tcp_port}/range/")
    try:
        yield state, observed, release, four_requests
    finally:
        release.set()
        await runner.cleanup()


async def test_only_sha1_prefix_is_sent_and_local_list_runs_first(
    range_api: RangeFixture,
) -> None:
    _, observed, _, _ = range_api
    policy = PasswordPolicy(PwnedPasswords(timeout_seconds=1).contains)
    with pytest.raises(PasswordCompromisedError, match="password is compromised"):
        await policy.check("  Password123  ")
    assert observed == []
    with pytest.raises(PasswordCompromisedError, match="password is compromised"):
        await policy.check(SYNTHETIC_PASSWORD)
    assert observed == [(f"/range/{DIGEST[:5]}", "true", b"")]


async def test_padding_and_invalid_responses_fall_back(
    range_api: RangeFixture,
) -> None:
    state, observed, _, _ = range_api
    lookup = PwnedPasswords(timeout_seconds=1)
    for status, body in [(200, f"{DIGEST[5:]}:0"), (200, "malformed"), (302, ""), (429, "")]:
        state.update(status=str(status), body=body)
        assert not await lookup.contains(SYNTHETIC_PASSWORD)
    assert len(observed) == 4


async def test_timeout_leaves_local_policy_available(
    range_api: RangeFixture,
) -> None:
    state, _, release, _ = range_api
    state["status"] = "504"
    lookup = PwnedPasswords(timeout_seconds=0.02)
    assert not await lookup.contains(SYNTHETIC_PASSWORD)
    release.set()


async def test_required_lookup_rejects_unverified_password_on_bad_response(
    range_api: RangeFixture,
) -> None:
    state, _, _, _ = range_api
    lookup = PwnedPasswords(timeout_seconds=1, required=True)
    for status, body in [(200, "malformed"), (302, ""), (429, "")]:
        state.update(status=str(status), body=body)
        with pytest.raises(AuthBusyError, match="verification is unavailable"):
            await lookup.contains(SYNTHETIC_PASSWORD)

    state.update(status="200", body=f"{DIGEST[5:]}:0")
    assert not await lookup.contains(SYNTHETIC_PASSWORD)


def test_breach_check_is_configurable_in_local_fixtures() -> None:
    assert not Settings(_env_file=None, app_env="test").use_password_breach_check
    assert Settings(
        _env_file=None, app_env="test", password_breach_check=True
    ).use_password_breach_check


async def test_healthy_provider_capacity_does_not_bypass_policy(
    range_api: RangeFixture,
) -> None:
    state, observed, release, four_requests = range_api
    lookup = PwnedPasswords(timeout_seconds=3)
    state["status"] = "504"
    tasks = [asyncio.create_task(lookup.contains(SYNTHETIC_PASSWORD)) for _ in range(4)]
    try:
        async with asyncio.timeout(2):
            await four_requests.wait()
        with pytest.raises(AuthBusyError):
            await lookup.contains(SYNTHETIC_PASSWORD)
        assert len(observed) == 4
    finally:
        release.set()
        await asyncio.gather(*tasks)
    state["status"] = "200"
    assert await lookup.contains(SYNTHETIC_PASSWORD)


@pytest.mark.skipif(not DATABASE_URL, reason="PostgreSQL integration test")
async def test_register_and_valid_reset_enforce_remote_policy(
    range_api: RangeFixture,
) -> None:
    assert DATABASE_URL is not None
    _, observed, _, _ = range_api
    tenant_id = uuid4()
    domain = f"breach-policy-{tenant_id.hex[:10]}.test"
    origin = f"https://{domain}"
    settings = Settings(
        _env_file=None, app_env="test", database_url=DATABASE_URL, password_breach_check=True
    )
    engine = create_engine(DATABASE_URL)
    sessions = create_session_factory(engine)
    app = create_app(settings, session_factory=sessions)
    headers = {"Origin": origin, "Sec-Fetch-Site": "same-origin"}
    email = f"rider@{domain}"
    try:
        async with sessions.begin() as session:
            session.add(
                Tenant(id=tenant_id, name="Breach QA", slug=domain.split(".")[0], domain=domain)
            )
        async with (
            app.router.lifespan_context(app),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=origin, headers=headers
            ) as client,
        ):
            denied = await client.post(
                "/api/v1/auth/register", json={"email": email, "password": SYNTHETIC_PASSWORD}
            )
            assert denied.status_code == 422
            assert "password" in denied.json()["fields"]
            assert len(observed) == 1

            invalid = await client.post(
                "/api/v1/auth/password/reset",
                json={"token": "synthetic-unknown-token-123", "password": SYNTHETIC_PASSWORD},
            )
            assert invalid.status_code == 401
            assert len(observed) == 1

            created = await client.post(
                "/api/v1/auth/register", json={"email": email, "password": "Other local phrase"}
            )
            assert created.status_code == 201
            user_id = UUID(created.json()["user"]["id"])
            forgot = await client.post("/api/v1/auth/password/forgot", json={"email": email})
            assert forgot.status_code == 202
            async with sessions() as session:
                encrypted = await session.scalar(
                    select(PasswordResetTokenRecord.token_secret_enc).where(
                        PasswordResetTokenRecord.tenant_id == tenant_id,
                        PasswordResetTokenRecord.user_id == user_id,
                    )
                )
            assert encrypted is not None
            token = app.state.secret_box.decrypt(encrypted, context=f"reset:{tenant_id}:{user_id}")
            denied_reset = await client.post(
                "/api/v1/auth/password/reset",
                json={"token": token, "password": SYNTHETIC_PASSWORD},
            )
            assert denied_reset.status_code == 422
            assert observed[-1][0] == f"/range/{DIGEST[:5]}"
            assert len(observed) == 3
    finally:
        try:
            async with sessions.begin() as session:
                await session.execute(delete(Tenant).where(Tenant.id == tenant_id))
        finally:
            await engine.dispose()
