from abc import ABC, abstractmethod
from uuid import UUID

from src.domain.value_objects.slug import Slug
from src.domain.value_objects.time_range import TimeRange


class IPublicAvailabilityRepository(ABC):
    @abstractmethod
    async def get_lot_periods(
        self, *, slug: Slug, period: TimeRange
    ) -> tuple[UUID, list[TimeRange]] | None:
        """Return a visible lot ID and its overlapping active periods."""
        raise NotImplementedError

    @abstractmethod
    async def get_occupancy_periods(
        self, *, period: TimeRange, category_id: UUID | None
    ) -> tuple[int, list[tuple[UUID, TimeRange]]]:
        """Return the eligible lot count and overlapping active periods clipped to the request."""
        raise NotImplementedError
