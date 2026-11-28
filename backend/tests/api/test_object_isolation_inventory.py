"""Inventory of API path identifiers and end-to-end tenant/user isolation."""

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import Range

from app.db import create_engine, create_session_factory
from app.models import User
from src.infrastructure.postgres.models.battery_stock_record import BatteryStockRecord
from src.infrastructure.postgres.models.lot_record import LotRecord
from src.infrastructure.postgres.models.occupancy_record import OccupancyRecord
from src.infrastructure.postgres.models.offer_version_record import OfferVersionRecord
from src.infrastructure.postgres.models.push_subscription_record import PushSubscriptionRecord
from src.infrastructure.postgres.models.rental_record import RentalRecord
from src.infrastructure.postgres.models.ticket_record import TicketRecord
from src.infrastructure.postgres.models.verification_request_record import VerificationRequestRecord
from tests.api.test_admin_calendar_api import (
    DATABASE_URL,
    SeededCalendarAPI,
    auth,
    cleanup_calendar,
    client_for,
    login,
    seed_calendar,
)
from tests.api.test_contract_generated import OPERATIONS

pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="PostgreSQL integration test")
TODAY = datetime.now(UTC).date()
DAY = TODAY + timedelta(days=2)
START = datetime.combine(DAY, datetime.min.time(), tzinfo=UTC)
END = START + timedelta(days=1)
PERIOD = {"from": START.isoformat(), "to": END.isoformat()}


async def add_foreign_resources(seed: SeededCalendarAPI) -> dict[str, str]:
    assert DATABASE_URL is not None
    engine = create_engine(DATABASE_URL)
    try:
        async with create_session_factory(engine).begin() as session:
            lot = await session.get_one(LotRecord, seed.lot_b_id)
            foreign_owner = (
                await session.scalars(select(User).where(User.tenant_id == seed.tenant_b))
            ).one()
            same_tenant = User(
                id=uuid4(),
                tenant_id=seed.tenant_a,
                name="Other rider",
                role="user",
                email=f"other-{seed.tenant_a.hex[:10]}@example.test",
                verification_status="approved",
            )
            rental, occupancy, block = uuid4(), uuid4(), uuid4()
            ticket, verification, offer, subscription = uuid4(), uuid4(), uuid4(), uuid4()
            session.add(same_tenant)
            for entity_id, kind in ((occupancy, "booking"), (block, "block")):
                is_booking = kind == "booking"
                start = START if is_booking else END
                session.add(
                    OccupancyRecord(
                        id=entity_id,
                        tenant_id=seed.tenant_b,
                        lot_id=lot.id,
                        kind=kind,
                        period=Range(start, start + timedelta(days=1), bounds="[)"),
                        status="active",
                        ref_id=rental if is_booking else None,
                        reason=None if is_booking else "Foreign block",
                        created_by=None if is_booking else foreign_owner.id,
                    )
                )
            await session.flush()
            session.add_all(
                [
                    RentalRecord(
                        id=rental,
                        tenant_id=seed.tenant_b,
                        user_id=foreign_owner.id,
                        lot_id=lot.id,
                        occupancy_id=occupancy,
                        variant_id=uuid4(),
                        battery_count=0,
                        start_time=START,
                        end_time=END,
                        cancellation_deadline=START - timedelta(days=1),
                        price_minor=1200,
                        currency="RUB",
                        status="booked",
                    ),
                    VerificationRequestRecord(
                        id=verification,
                        tenant_id=seed.tenant_b,
                        user_id=foreign_owner.id,
                        passport_enc="fixture not decrypted in tenant A",
                        status="pending",
                    ),
                    OfferVersionRecord(
                        id=offer,
                        tenant_id=seed.tenant_b,
                        version=1,
                        title="Foreign offer",
                        body="Private draft",
                        status="draft",
                    ),
                    BatteryStockRecord(
                        tenant_id=seed.tenant_b,
                        battery_type="foreign-battery",
                        name="Foreign",
                        quantity=50,
                    ),
                    PushSubscriptionRecord(
                        id=subscription,
                        tenant_id=seed.tenant_a,
                        user_id=same_tenant.id,
                        endpoint="https://fcm.googleapis.com/fcm/send/synthetic-isolation-fixture",
                        p256dh="unread-fixture",
                        auth="unread-fixture",
                    ),
                ]
            )
            await session.flush()
            session.add(
                TicketRecord(
                    id=ticket,
                    tenant_id=seed.tenant_b,
                    rental_id=rental,
                    category="other",
                    description="Foreign ticket fixture",
                )
            )
            return {
                "lot": str(lot.id),
                "slug": lot.slug,
                "rental": str(rental),
                "block": str(block),
                "ticket": str(ticket),
                "verification": str(verification),
                "offer": str(offer),
                "subscription": str(subscription),
                "user": str(foreign_owner.id),
                "category": str(lot.category_id),
                "battery": "foreign-battery",
            }
    finally:
        await engine.dispose()


async def subscription_is_active(id: str) -> bool:
    assert DATABASE_URL is not None
    engine = create_engine(DATABASE_URL)
    try:
        async with create_session_factory(engine)() as session:
            record = await session.get_one(PushSubscriptionRecord, UUID(id))
            return record.disabled_at is None
    finally:
        await engine.dispose()


@pytest.fixture
def tenant() -> Iterator[tuple[SeededCalendarAPI, dict[str, str]]]:
    seed = seed_calendar()
    try:
        yield seed, asyncio.run(add_foreign_resources(seed))
    finally:
        cleanup_calendar((seed.tenant_a, seed.tenant_b))


def requests() -> dict[tuple[str, str], tuple[dict[str, str], dict[str, Any]]]:
    # Each denial uses a valid payload to reach the object lookup.
    return {
        ("get", "/admin/analytics/lots/{lot_id}"): ({"lot_id": "lot"}, {"params": PERIOD}),
        ("delete", "/admin/batteries/{battery_type}"): ({"battery_type": "battery"}, {}),
        ("patch", "/admin/batteries/{battery_type}"): (
            {"battery_type": "battery"},
            {"json": {"quantity": 1}},
        ),
        ("patch", "/admin/categories/{category_id}"): (
            {"category_id": "category"},
            {"json": {"version": 1, "name": "No access"}},
        ),
        ("put", "/admin/categories/{category_id}/characteristics"): (
            {"category_id": "category"},
            {"json": {"version": 1, "items": [{"code": "size", "name": "Size", "type": "text"}]}},
        ),
        ("get", "/admin/lots/{id}"): ({"id": "lot"}, {}),
        ("patch", "/admin/lots/{id}"): (
            {"id": "lot"},
            {"json": {"version": 1, "name": "No access"}},
        ),
        ("post", "/admin/lots/{id}/status"): ({"id": "lot"}, {"json": {"status": "maintenance"}}),
        ("post", "/admin/lots/{lot_id}/blocks"): (
            {"lot_id": "lot"},
            {
                "json": {
                    "start_time": START.isoformat(),
                    "end_time": END.isoformat(),
                    "reason": "No access",
                }
            },
        ),
        ("delete", "/admin/lots/{lot_id}/blocks/{block_id}"): (
            {"lot_id": "lot", "block_id": "block"},
            {},
        ),
        ("get", "/admin/lots/{lot_id}/calendar"): ({"lot_id": "lot"}, {"params": PERIOD}),
        ("patch", "/admin/offers/{offer_id}"): (
            {"offer_id": "offer"},
            {"json": {"title": "No access"}},
        ),
        ("post", "/admin/offers/{offer_id}/publish"): ({"offer_id": "offer"}, {}),
        ("get", "/admin/rentals/{id}"): ({"id": "rental"}, {}),
        ("post", "/admin/rentals/{id}/cancel"): (
            {"id": "rental"},
            {"json": {"reason": "No access"}},
        ),
        ("post", "/admin/rentals/{id}/close"): (
            {"id": "rental"},
            {"json": {"comment": "No access", "lot_status": "active"}},
        ),
        ("get", "/admin/tickets/{id}"): ({"id": "ticket"}, {}),
        ("patch", "/admin/tickets/{id}"): (
            {"id": "ticket"},
            {"json": {"status": "in_progress", "version": 1}},
        ),
        ("post", "/admin/users/{user_id}/deactivate"): ({"user_id": "user"}, {}),
        ("get", "/admin/verification-requests/{id}"): ({"id": "verification"}, {}),
        ("post", "/admin/verification-requests/{id}/decision"): (
            {"id": "verification"},
            {"json": {"decision": "approved", "version": 1}},
        ),
        ("delete", "/me/push-subscriptions/{subscription_id}"): (
            {"subscription_id": "subscription"},
            {},
        ),
        ("get", "/me/rentals/{id}"): ({"id": "rental"}, {}),
        ("post", "/me/rentals/{id}/cancel"): ({"id": "rental"}, {}),
        ("post", "/me/rentals/{id}/tickets"): (
            {"id": "rental"},
            {"json": {"category": "other", "description": "Unauthorized ticket"}},
        ),
        ("get", "/me/tickets/{id}"): ({"id": "ticket"}, {}),
        ("get", "/me/verification-requests/{id}"): ({"id": "verification"}, {}),
        ("get", "/public/lots/{slug}"): ({"slug": "slug"}, {}),
        ("get", "/public/lots/{slug}/availability"): ({"slug": "slug"}, {"params": PERIOD}),
        ("get", "/public/lots/{slug}/quote"): (
            {"slug": "slug"},
            {"params": {"start": PERIOD["from"], "end": PERIOD["to"]}},
        ),
    }


def test_every_resource_route_has_a_cross_scope_case(
    tenant: tuple[SeededCalendarAPI, dict[str, str]],
) -> None:
    cases = requests()
    assert set(cases) == {
        (method, path.removeprefix("/api/v1")) for path, method in OPERATIONS if "{" in path
    }
    seed, resources = tenant
    with client_for(seed.domain_a) as client:
        headers = {
            "/admin": auth(login(client, seed.owner_a_email)),
            "/me": auth(login(client, seed.user_a_email)),
            "/public": {},
        }
        for (method, route), (lookup, kwargs) in cases.items():
            path = route.format_map({name: resources[value] for name, value in lookup.items()})
            section = "/" + route.split("/")[1]
            response = client.request(
                method,
                "/api/v1" + path,
                headers=headers[section] | {"Idempotency-Key": str(uuid4())},
                **kwargs,
            )
            # DELETE subscriptions intentionally returns an idempotent 204 for
            # inaccessible as well as missing IDs. Its target must remain active.
            expected = 204 if "push-subscriptions" in route else 404
            assert response.status_code == expected, f"{method} {route}: {response.text}"
            if expected == 404:
                assert response.json()["code"] == "not_found", route
    assert asyncio.run(subscription_is_active(resources["subscription"]))
