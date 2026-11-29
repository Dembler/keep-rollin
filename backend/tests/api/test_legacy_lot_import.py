import asyncio
import json
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from app.db import configure_session, create_engine, create_session_factory
from scripts.import_legacy_lots import (
    DATABASE_ROLE,
    DATABASE_URL_VAR,
    LegacyExtract,
    LegacyImportError,
    LegacyLot,
    import_lots,
)
from src.domain.entities.lot import Lot, LotStatus
from src.infrastructure.postgres.models.battery_stock_record import BatteryStockRecord
from src.infrastructure.postgres.models.characteristic_record import CharacteristicRecord
from src.infrastructure.postgres.repositories.admin_lot_repository import AdminLotRepository
from tests.api.test_admin_categories_api import (
    DATABASE_URL,
    SeededAdminCategories,
    cleanup_admin_categories,
    seed_admin_categories,
)

SOURCE_CATEGORY_ID = uuid4()
PRICE_MINOR = 9_007_199_254_740_993
PHOTO = "https://example.test/lot%20photo.jpg"


@pytest.fixture
def catalog() -> Iterator[SeededAdminCategories]:
    if DATABASE_URL is None:
        pytest.skip("DATABASE_URL is required for PostgreSQL integration tests")
    seeded = seed_admin_categories()

    async def add_stock_and_characteristic() -> None:
        engine = create_engine(DATABASE_URL)
        try:
            async with create_session_factory(engine)() as session:
                session.add_all(
                    [
                        BatteryStockRecord(
                            tenant_id=seeded.tenant_a, battery_type="48v", name="48 V", quantity=7
                        ),
                        BatteryStockRecord(
                            tenant_id=seeded.tenant_b, battery_type="36v", name="36 V", quantity=4
                        ),
                        CharacteristicRecord(
                            id=uuid4(),
                            tenant_id=seeded.tenant_a,
                            category_id=seeded.active_category_id,
                            name="Power",
                            code="power",
                            type="number",
                            is_required=True,
                        ),
                    ]
                )
                await session.commit()
        finally:
            await engine.dispose()

    try:
        asyncio.run(add_stock_and_characteristic())
        yield seeded
    finally:
        cleanup_admin_categories((seeded.tenant_a, seeded.tenant_b))


def legacy_lot(
    slug: str,
    rental_model: Literal["hourly", "daily", "custom"] = "daily",
    status: LotStatus = "active",
    *,
    currency: str = "RUB",
) -> LegacyLot:
    return LegacyLot(
        id=uuid4(),
        slug=slug,
        name="Historical lot",
        description="Historical description",
        category_id=SOURCE_CATEGORY_ID,
        photos=[PHOTO],
        characteristics={"power": 500},
        rental_model=rental_model,
        price_minor=PRICE_MINOR,
        currency=currency,
        status=status,
        is_bookable=status == "active",
    )


def extract(*lots: LegacyLot, category_id: UUID, battery_type: str = "48v") -> LegacyExtract:
    return LegacyExtract(
        lots=list(lots),
        category_map={str(SOURCE_CATEGORY_ID): category_id},
        battery_type_map={str(lot.id): battery_type for lot in lots},
    )


def run_import(path: Path, tenant_id: UUID, *args: str) -> subprocess.CompletedProcess[str]:
    assert DATABASE_URL is not None
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "scripts.import_legacy_lots",
            str(path),
            "--tenant-id",
            str(tenant_id),
            *args,
        ],
        cwd=Path(__file__).resolve().parents[2],
        env={**os.environ, DATABASE_URL_VAR: DATABASE_URL},
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


async def target_catalog(tenant_id: UUID) -> tuple[dict[str, Lot], dict[str, int]]:
    assert DATABASE_URL is not None
    engine = create_engine(DATABASE_URL)
    try:
        async with create_session_factory(engine)() as session:
            configure_session(session, tenant_id=tenant_id, database_role=DATABASE_ROLE)
            lots, _ = await AdminLotRepository(session).list_page(
                category_id=None, status=None, query=None, limit=10, offset=0
            )
            stock = await session.execute(
                select(BatteryStockRecord.battery_type, BatteryStockRecord.quantity)
            )
            return {lot.slug.value: lot for lot in lots}, {kind: count for kind, count in stock}
    finally:
        await engine.dispose()


def test_cli_dry_run_then_apply_and_reject_replay(
    tmp_path: Path, catalog: SeededAdminCategories
) -> None:
    sources = [
        legacy_lot("old-hourly", "hourly"),
        legacy_lot("old-daily", "daily"),
        legacy_lot("old-custom", "custom", "archived"),
    ]
    source = extract(*sources, category_id=catalog.active_category_id)
    path = tmp_path / "legacy-lots.json"
    path.write_text(source.model_dump_json(exclude_none=True), encoding="utf-8")
    before = asyncio.run(target_catalog(catalog.tenant_a))

    dry_run = run_import(path, catalog.tenant_a)
    assert dry_run.returncode == 0, dry_run.stderr
    assert json.loads(dry_run.stdout) == {
        "mode": "dry-run",
        "tenant_id": str(catalog.tenant_a),
        "lot_ids": {str(lot.id): None for lot in sources},
    }
    assert asyncio.run(target_catalog(catalog.tenant_a)) == before

    applied = run_import(path, catalog.tenant_a, "--apply")
    assert applied.returncode == 0, applied.stderr
    result = json.loads(applied.stdout)
    assert result["mode"] == "applied"
    assert result["tenant_id"] == str(catalog.tenant_a)
    lots, stock = asyncio.run(target_catalog(catalog.tenant_a))
    assert stock == before[1] == {"48v": 7}
    assert lots.pop(catalog.lot_slug) == before[0][catalog.lot_slug]
    assert len(lots) == len(sources)
    assert set(result["lot_ids"]) == {str(old.id) for old in sources}
    for old, unit in zip(sources, ("hour", "day", "day"), strict=True):
        lot = lots[old.slug]
        assert result["lot_ids"][str(old.id)] == str(lot.id)
        assert lot.id != old.id
        assert lot.category_id == catalog.active_category_id
        assert lot.name.value == old.name
        assert lot.description == old.description
        assert lot.currency == old.currency
        assert lot.status == old.status
        assert lot.is_bookable == old.is_bookable
        assert lot.photos == tuple(old.photos)
        assert lot.characteristics == old.characteristics
        assert lot.rental_unit == unit
        assert lot.allowed_durations.value == [1]
        assert lot.battery_type == "48v"
        (variant,) = lot.variants
        assert variant.is_active and variant.battery_count.value == 1
        (tier,) = variant.price_tiers
        assert tier.min_units == 1 and tier.price_per_unit_minor == PRICE_MINOR

    replay = run_import(path, catalog.tenant_a, "--apply")
    assert replay.returncode == 1
    assert "slug already exists in target tenant" in replay.stderr
    assert not replay.stdout
    assert asyncio.run(target_catalog(catalog.tenant_a)) == (before[0] | lots, stock)
    assert asyncio.run(target_catalog(catalog.tenant_b)) == ({}, {"36v": 4})


@pytest.mark.parametrize("problem", ["slug", "category", "stock", "currency", "maintenance"])
async def test_invalid_batches_rollback(catalog: SeededAdminCategories, problem: str) -> None:
    assert DATABASE_URL is not None
    new_lot = legacy_lot("new-lot")
    invalid = legacy_lot(
        catalog.lot_slug if problem == "slug" else "invalid-lot",
        status="maintenance" if problem == "maintenance" else "active",
        currency="EUR" if problem == "currency" else "RUB",
    )
    if problem == "category":
        invalid = invalid.model_copy(update={"category_id": uuid4()})
    source = extract(new_lot, invalid, category_id=catalog.active_category_id)
    if problem == "category":
        source.category_map[str(invalid.category_id)] = catalog.category_b_id
    if problem == "stock":
        source.battery_type_map[str(invalid.id)] = "36v"
    messages = {
        "slug": "slug already exists",
        "category": "category not found in target tenant",
        "stock": "battery type is missing in tenant stock",
        "currency": "currency differs",
        "maintenance": "maintenance requires historical occupancy",
    }
    before = await target_catalog(catalog.tenant_a)

    with pytest.raises(LegacyImportError, match=messages[problem]):
        await import_lots(DATABASE_URL, catalog.tenant_a, source, apply=True)

    assert await target_catalog(catalog.tenant_a) == before
    assert await target_catalog(catalog.tenant_b) == ({}, {"36v": 4})


def test_missing_explicit_mapping_is_rejected() -> None:
    source = extract(legacy_lot("old-lot"), category_id=uuid4())
    source.battery_type_map.clear()

    with pytest.raises(LegacyImportError, match="battery_type_map"):
        source.requests()
