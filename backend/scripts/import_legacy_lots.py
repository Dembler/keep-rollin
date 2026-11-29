"""Import a pre-CR-01 Lot extract into one tenant's current catalog."""

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from app.db import configure_session, create_engine, create_session_factory
from app.models import Tenant
from src.application.dtos.admin_lot_dto import CharacteristicsInput, CreateLotRequest
from src.application.dtos.battery_stock_dto import BatteryType
from src.domain.entities.lot import LotStatus
from src.infrastructure.postgres.models.battery_stock_record import BatteryStockRecord
from src.infrastructure.postgres.models.lot_record import LotRecord
from src.infrastructure.postgres.repositories.admin_lot_repository import (
    AdminLotNotFoundError,
    AdminLotRepository,
    AdminLotSlugTakenError,
    InvalidLotFieldsError,
)

DATABASE_URL_VAR = "LEGACY_LOT_IMPORT_DATABASE_URL"
DATABASE_ROLE = "keep_rollin_app"


class LegacyImportError(ValueError):
    pass


class LegacyLot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    slug: str
    name: str
    description: str | None = None
    category_id: UUID
    photos: list[str]
    characteristics: CharacteristicsInput
    rental_model: Literal["hourly", "daily", "custom"]
    price_minor: StrictInt
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    status: LotStatus
    is_bookable: StrictBool

    def to_create_request(self, category_id: UUID, battery_type: str) -> CreateLotRequest:
        if self.status in ("maintenance", "overdue"):
            raise LegacyImportError(f"lot {self.id}: {self.status} requires historical occupancy")
        if self.is_bookable != (self.status == "active"):
            raise LegacyImportError(f"lot {self.id}: is_bookable conflicts with status")

        payload = CreateLotRequest.model_validate(
            {
                "category_id": category_id,
                "slug": self.slug,
                "name": self.name,
                "description": self.description,
                "photos": self.photos,
                "characteristics": self.characteristics,
                "rental_unit": "hour" if self.rental_model == "hourly" else "day",
                "allowed_durations": [1],
                "battery_type": battery_type,
                "status": self.status,
                "variants": [
                    {
                        "battery_count": 1,
                        "price_tiers": [{"min_units": 1, "price_per_unit_minor": self.price_minor}],
                    }
                ],
            }
        )
        if payload.name != self.name or payload.photos != self.photos:
            raise LegacyImportError(f"lot {self.id}: name and photos must use current formatting")
        return payload


class LegacyExtract(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lots: list[LegacyLot] = Field(min_length=1)
    category_map: dict[str, UUID]
    battery_type_map: dict[str, BatteryType]

    def requests(self) -> list[tuple[UUID, CreateLotRequest]]:
        lot_ids = {str(lot.id) for lot in self.lots}
        if len(lot_ids) != len(self.lots):
            raise LegacyImportError("source lot IDs must be unique")
        if len({lot.slug for lot in self.lots}) != len(self.lots):
            raise LegacyImportError("source lot slugs must be unique")
        if self.category_map.keys() != {str(lot.category_id) for lot in self.lots}:
            raise LegacyImportError("category_map must map each source category UUID exactly once")
        if self.battery_type_map.keys() != lot_ids:
            raise LegacyImportError("battery_type_map must map each source lot UUID exactly once")

        requests = []
        for lot in self.lots:
            try:
                request = lot.to_create_request(
                    self.category_map[str(lot.category_id)], self.battery_type_map[str(lot.id)]
                )
            except ValidationError as exc:
                raise LegacyImportError(f"lot {lot.id}: {_validation_summary(exc)}") from None
            requests.append((lot.id, request))
        return requests


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise LegacyImportError("JSON object keys must be unique")
        result[key] = value
    return result


def _validation_summary(error: ValidationError) -> str:
    # Validation errors may contain raw field values, including private photo URLs.
    errors = error.errors(include_input=False, include_context=False, include_url=False)
    fields = (
        LegacyExtract.model_fields.keys()
        | LegacyLot.model_fields.keys()
        | CreateLotRequest.model_fields.keys()
    )
    return ", ".join(
        f"{'.'.join(str(part) for part in issue['loc'] if isinstance(part, int) or part in fields)}"
        f" ({issue['type']})"
        for issue in errors
    )


async def import_lots(
    database_url: str, tenant_id: UUID, extract: LegacyExtract, *, apply: bool
) -> dict[UUID, UUID | None]:
    requests = extract.requests()
    engine = create_engine(database_url)
    try:
        async with create_session_factory(engine)() as session:
            configure_session(session, tenant_id=tenant_id, database_role=DATABASE_ROLE)
            currency = await session.scalar(
                select(Tenant.currency).where(Tenant.id == tenant_id).with_for_update(read=True)
            )
            if currency is None:
                raise LegacyImportError("target tenant does not exist")
            for source in extract.lots:
                if source.currency != currency:
                    raise LegacyImportError(f"lot {source.id}: currency differs from target tenant")

            used_id = await session.scalar(
                select(LotRecord.id)
                .where(
                    LotRecord.tenant_id == tenant_id, LotRecord.id.in_(id_ for id_, _ in requests)
                )
                .limit(1)
            )
            if used_id is not None:
                raise LegacyImportError(f"lot {used_id}: source ID already exists in target tenant")

            stock_types = set(
                await session.scalars(
                    select(BatteryStockRecord.battery_type)
                    .where(
                        BatteryStockRecord.tenant_id == tenant_id,
                        BatteryStockRecord.battery_type.in_(extract.battery_type_map.values()),
                    )
                    .with_for_update(read=True, key_share=True)
                )
            )
            repository = AdminLotRepository(session)
            ids: dict[UUID, UUID | None] = {}
            for source_id, request in requests:
                if request.battery_type not in stock_types:
                    raise LegacyImportError(
                        f"lot {source_id}: battery type is missing in tenant stock"
                    )
                try:
                    lot = await repository.create(request)
                except AdminLotNotFoundError:
                    raise LegacyImportError(
                        f"lot {source_id}: category not found in target tenant"
                    ) from None
                except AdminLotSlugTakenError:
                    raise LegacyImportError(
                        f"lot {source_id}: slug already exists in target tenant"
                    ) from None
                except InvalidLotFieldsError as exc:
                    fields = ", ".join(sorted(exc.fields))
                    raise LegacyImportError(
                        f"lot {source_id}: invalid current fields ({fields})"
                    ) from None
                ids[source_id] = lot.id if apply else None
            if apply:
                await session.commit()
            else:
                await session.rollback()
            return ids
    finally:
        await engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("extract", type=Path, help="UTF-8 JSON Lot extract and mapping")
    parser.add_argument("--tenant-id", type=UUID, required=True)
    parser.add_argument("--apply", action="store_true", help="commit instead of rolling back")
    args = parser.parse_args()
    database_url = os.getenv(DATABASE_URL_VAR)
    if not database_url:
        parser.error(f"set {DATABASE_URL_VAR} to the target PostgreSQL URL")

    try:
        extract = LegacyExtract.model_validate(
            json.loads(
                args.extract.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_object
            )
        )
        ids = asyncio.run(import_lots(database_url, args.tenant_id, extract, apply=args.apply))
    except ValidationError as exc:
        print(_validation_summary(exc), file=sys.stderr)
        return 1
    except (LegacyImportError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (OSError, SQLAlchemyError, ValueError) as exc:
        print(f"legacy lot import failed ({type(exc).__name__})", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "mode": "applied" if args.apply else "dry-run",
                "tenant_id": str(args.tenant_id),
                "lot_ids": {
                    str(source): str(target) if target else None for source, target in ids.items()
                },
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
