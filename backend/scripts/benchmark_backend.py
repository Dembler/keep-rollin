"""Run k6 against a disposable migrated PostgreSQL/loopback instance."""

import argparse
import asyncio
import json
import logging
import os
import secrets
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import uvicorn
from aiohttp import ClientError, ClientSession, ClientTimeout
from pydantic import ValidationError
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db import configure_session, create_engine, create_session_factory
from app.main import create_app
from app.models import Tenant, User
from src.application.dtos.auth_dto import LoginResponse
from src.domain.entities.user_account import InvalidTokenError
from src.infrastructure.postgres.models.audit_log_record import AuditLogRecord
from src.infrastructure.postgres.models.category_record import CategoryRecord
from src.infrastructure.postgres.models.lot_price_tier_record import LotPriceTierRecord
from src.infrastructure.postgres.models.lot_record import LotRecord
from src.infrastructure.postgres.models.lot_variant_record import LotVariantRecord
from src.infrastructure.postgres.models.rental_record import RentalRecord
from src.infrastructure.postgres.repositories.offer_repository import OfferRepository
from src.infrastructure.security.password_hasher import Argon2PasswordHasher
from src.infrastructure.security.token_service import JwtTokenService

RENTER_EMAIL = "renter@benchmark.test"


async def seed(
    session: AsyncSession, tenant: Tenant, renter: UUID, password_hash: str, count: int
) -> list[dict[str, str]]:
    category = CategoryRecord(id=uuid4(), tenant_id=tenant.id, name="Benchmark", slug="bench")
    session.add(tenant)
    await session.flush()
    session.add_all(
        [
            category,
            User(
                id=renter,
                tenant_id=tenant.id,
                email=RENTER_EMAIL,
                name="Synthetic renter",
                password_hash=password_hash,
                verification_status="approved",
            ),
        ]
    )
    await session.flush()
    result = []
    for index in range(count):
        lot_id, variant_id = uuid4(), uuid4()
        slug = f"bench-{index:04}"
        session.add(
            LotRecord(
                id=lot_id,
                tenant_id=tenant.id,
                category_id=category.id,
                slug=slug,
                name=slug,
                rental_unit="hour",
                status="active",
                allowed_durations=[1],
                variants=[
                    LotVariantRecord(
                        id=variant_id,
                        tenant_id=tenant.id,
                        battery_count=0,
                        price_tiers=[
                            LotPriceTierRecord(
                                id=uuid4(),
                                tenant_id=tenant.id,
                                min_units=1,
                                price_per_unit_minor=4000,
                            )
                        ],
                    )
                ],
            )
        )
        result.append({"id": str(lot_id), "variant": str(variant_id), "slug": slug})
    await session.flush()
    configure_session(session, tenant_id=tenant.id, database_role="keep_rollin_app")
    offers = OfferRepository(session)
    terms = await offers.create_draft(title="Benchmark terms", body="Synthetic only")
    await offers.publish(terms.id)
    await offers.accept(user_id=renter, offer_version_id=terms.id, ip=None)
    return result


async def login_renter(
    port: int, domain: str, tenant_id: UUID, renter: UUID, password: str, settings: Settings
) -> str:
    headers = {"Host": domain, "Origin": f"http://{domain}", "Sec-Fetch-Site": "same-origin"}
    async with ClientSession(timeout=ClientTimeout(total=10), trust_env=False) as client:
        try:
            async with client.post(
                f"http://127.0.0.1:{port}/api/v1/auth/login",
                headers=headers,
                json={"email": RENTER_EMAIL, "password": password},
                allow_redirects=False,
            ) as response:
                if response.status != 200:
                    raise SystemExit(f"Benchmark renter login returned HTTP {response.status}")
                result = LoginResponse.model_validate_json(await response.read())
        except (ClientError, TimeoutError, ValidationError):
            raise SystemExit("Benchmark renter login failed") from None

    token = result.access_token
    if token is None:
        raise SystemExit("Benchmark renter login did not issue an access token")
    try:
        claims = JwtTokenService(secret=settings.jwt_secret).decode_access(token)
    except InvalidTokenError:
        raise SystemExit("Benchmark renter login issued an invalid access token") from None
    if claims.sid is None or (claims.sub, claims.tnt, claims.role) != (renter, tenant_id, "user"):
        raise SystemExit("Benchmark renter login did not issue a session-bound renter token")
    return token


async def run_k6(binary: str, output: Path, port: int, fixture: dict[str, object]) -> int:
    with TemporaryDirectory(prefix="keep-rollin-benchmark-") as temp:
        fixture_path = Path(temp) / "fixture.json"
        fixture_path.write_text(
            json.dumps(fixture | {"base": f"http://127.0.0.1:{port}"}), encoding="utf-8"
        )
        # An HTTP debug setting in the local k6 configuration could log the bearer token.
        config_path = Path(temp) / "config.json"
        config_path.write_text("{}", encoding="utf-8")
        benchmark_env = os.environ.copy()
        benchmark_env.pop("K6_HTTP_DEBUG", None)
        benchmark_env["KEEP_ROLLIN_BENCHMARK_FIXTURE"] = str(fixture_path)
        process = await asyncio.create_subprocess_exec(
            binary,
            "run",
            "--config",
            str(config_path),
            "--summary-export",
            str(output),
            str(Path(__file__).with_suffix(".js")),
            env=benchmark_env,
        )
        try:
            return await process.wait()
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()


async def benchmark(binary: str, count: int, output: Path) -> None:
    dsn = os.environ.get("BENCHMARK_DATABASE_URL", "")
    parsed = urlsplit(dsn)
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1"} or not parsed.path.startswith(
        "/keep_rollin_benchmark"
    ):
        raise SystemExit("Use a disposable loopback keep_rollin_benchmark database")
    tenant_id, renter = uuid4(), uuid4()
    slug = f"backend-benchmark-{tenant_id.hex[:12]}"
    tenant = Tenant(id=tenant_id, slug=slug, name=slug, domain=f"{slug}.test", timezone="UTC")
    settings = Settings(
        _env_file=None, app_env="test", database_url=dsn, jwt_secret=uuid4().hex + uuid4().hex
    )
    engine = create_engine(dsn)
    sessions = create_session_factory(engine)
    start = datetime.now(UTC).replace(minute=0, second=0, microsecond=0) + timedelta(days=3)
    password = secrets.token_urlsafe(32)
    password_hash = Argon2PasswordHasher().hash(password)
    try:
        async with sessions.begin() as session:
            lots = await seed(session, tenant, renter, password_hash, count)
        fixture: dict[str, object] = {
            "domain": tenant.domain,
            "lots": lots,
            "start": start.isoformat(),
            "end": (start + timedelta(hours=1)).isoformat(),
        }
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            application = create_app(settings)
            logging.getLogger("app.access").setLevel(logging.WARNING)
            server = uvicorn.Server(
                uvicorn.Config(application, access_log=False, log_level="error")
            )
            task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                async with asyncio.timeout(10):
                    while not server.started:
                        if task.done():
                            raise RuntimeError("Uvicorn did not start")
                        await asyncio.sleep(0.05)
                fixture["token"] = await login_renter(
                    port, tenant.domain, tenant_id, renter, password, settings
                )
                code = await run_k6(binary, output, port, fixture)
            finally:
                server.should_exit = True
                await task
        async with sessions() as session:
            committed = await session.scalar(
                select(func.count())
                .select_from(RentalRecord)
                .where(RentalRecord.tenant_id == tenant_id)
            )
        if code or committed != count:
            raise SystemExit(f"k6 exited {code}, committed {committed} of {count} bookings")
    finally:
        try:
            async with sessions.begin() as session:
                await session.execute(
                    delete(AuditLogRecord).where(AuditLogRecord.tenant_id == tenant_id)
                )
                await session.execute(delete(Tenant).where(Tenant.id == tenant_id))
        finally:
            await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--k6", default="k6")
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("--json", type=Path, required=True)
    args = parser.parse_args()
    if not 30 <= args.count <= 1000:
        parser.error("--count must be 30-1000")
    asyncio.run(benchmark(args.k6, args.count, args.json.resolve()))


if __name__ == "__main__":
    main()
