from dataclasses import dataclass

from src.application.dtos.availability_dto import (
    AvailabilityDTO,
    BusyIntervalDTO,
    FreeWindowDTO,
)
from src.application.handlers.i_handler import IHandler
from src.application.repositories.i_public_availability_repository import (
    IPublicAvailabilityRepository,
)
from src.domain.exceptions import InvalidSlugError
from src.domain.value_objects.slug import Slug
from src.domain.value_objects.time_range import TimeRange


@dataclass(frozen=True)
class GetLotAvailabilityQuery:
    slug: str
    period: TimeRange


class GetLotAvailabilityHandler(IHandler[GetLotAvailabilityQuery, AvailabilityDTO | None]):
    def __init__(self, repository: IPublicAvailabilityRepository) -> None:
        self._repository = repository

    async def handle(self, request: GetLotAvailabilityQuery) -> AvailabilityDTO | None:
        try:
            slug = Slug.create(request.slug)
        except InvalidSlugError:
            return None

        result = await self._repository.get_lot_periods(slug=slug, period=request.period)
        if result is None:
            return None

        lot_id, occupancies = result
        busy = [
            BusyIntervalDTO(
                start=occupancy.start,
                end=occupancy.end,
                kind="busy",
            )
            for occupancy in occupancies
        ]
        return AvailabilityDTO.build(
            lot_id=lot_id,
            from_=request.period.start,
            to=request.period.end,
            busy=busy,
            next_free=self._next_free(request.period, occupancies),
        )

    @staticmethod
    def _next_free(period: TimeRange, occupancies: list[TimeRange]) -> FreeWindowDTO | None:
        cursor = period.start
        for occupancy in sorted(occupancies, key=lambda item: item.start):
            if occupancy.end <= cursor:
                continue
            if occupancy.start > cursor:
                end = min(occupancy.start, period.end)
                if cursor < end:
                    return FreeWindowDTO(start=cursor, end=end)
            if occupancy.end > cursor:
                cursor = occupancy.end
            if cursor >= period.end:
                return None
        if cursor < period.end:
            return FreeWindowDTO(start=cursor, end=period.end)
        return None
