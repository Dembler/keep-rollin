from collections.abc import Awaitable, Callable
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from src.application.services.uploads import UploadStorage
from src.infrastructure.postgres.repositories.rental_escalation_repository import (
    RentalEscalationRepository,
)
from src.infrastructure.postgres.repositories.rental_lifecycle_repository import (
    RentalLifecycleRepository,
)
from src.infrastructure.postgres.repositories.rental_reminder_repository import (
    RentalReminderRepository,
)
from src.infrastructure.postgres.repositories.worker_maintenance_repository import (
    WorkerMaintenanceRepository,
)
from src.infrastructure.postgres.repositories.worker_retention_repository import (
    WorkerRetentionRepository,
)

Job = Callable[[AsyncSession, datetime, int, str], Awaitable[int]]


async def transition_rentals(
    session: AsyncSession, now: datetime, batch_size: int, trace_id: str
) -> int:
    result = await RentalLifecycleRepository(session).process_batch(
        now=now, limit=batch_size, request_id=trace_id
    )
    return result.activated + result.overdue


async def return_maintenance_lots(
    session: AsyncSession, now: datetime, batch_size: int, trace_id: str
) -> int:
    return await WorkerMaintenanceRepository(session).return_from_maintenance(
        now=now, batch_size=batch_size, trace_id=trace_id
    )


async def expire_idempotency_keys(
    session: AsyncSession, now: datetime, batch_size: int, trace_id: str
) -> int:
    return await WorkerMaintenanceRepository(session).delete_expired_idempotency_keys(
        now=now, batch_size=batch_size
    )


async def enqueue_rental_reminders(
    session: AsyncSession, now: datetime, batch_size: int, trace_id: str
) -> int:
    return await RentalReminderRepository(session).enqueue_due(now=now, limit=batch_size)


async def enqueue_overdue_escalations(
    session: AsyncSession, now: datetime, batch_size: int, trace_id: str
) -> int:
    return await RentalEscalationRepository(session).enqueue_due(now=now, limit=batch_size)


def create_retention_jobs(storage: UploadStorage) -> dict[str, Job]:
    async def claim_orphans(
        session: AsyncSession, now: datetime, batch_size: int, trace_id: str
    ) -> int:
        return await WorkerRetentionRepository(session).claim_orphans(now=now, limit=batch_size)

    async def expire_verification_documents(
        session: AsyncSession, now: datetime, batch_size: int, trace_id: str
    ) -> int:
        return await WorkerRetentionRepository(session).expire_verification_documents(
            now=now, limit=batch_size, trace_id=trace_id
        )

    async def delete_claimed(
        session: AsyncSession, now: datetime, batch_size: int, trace_id: str
    ) -> int:
        return await WorkerRetentionRepository(session).delete_claimed(
            storage, now=now, trace_id=trace_id
        )

    return {
        "orphan_upload_expiry": claim_orphans,
        "verification_document_expiry": expire_verification_documents,
        "storage_deletion": delete_claimed,
    }


JOBS: dict[str, Job] = {
    "rental_reminders": enqueue_rental_reminders,
    "rental_lifecycle": transition_rentals,
    "rental_overdue_escalation": enqueue_overdue_escalations,
    "maintenance_expiry": return_maintenance_lots,
    "idempotency_expiry": expire_idempotency_keys,
}
