from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import DateTime, column, func, insert, literal, literal_column, select, table
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from app.models import User
from src.domain.entities.notification_preferences import OVERDUE_ESCALATION_EVENT
from src.domain.entities.outbox_message import OutboxMessage
from src.infrastructure.postgres.models.outbox_message_record import OutboxMessageRecord
from src.infrastructure.postgres.models.rental_record import RentalRecord

ESCALATION_INTERVAL = timedelta(hours=24)
OVERDUE: ColumnElement[str] = literal_column("'overdue'")
INITIAL_ALERT: ColumnElement[str] = literal_column("'rental.overdue.admin'")
escalation = table(
    "rental_overdue_escalation",
    column("id", PGUUID(as_uuid=True)),
    column("tenant_id", PGUUID(as_uuid=True)),
    column("rental_id", PGUUID(as_uuid=True)),
    column("created_at", DateTime(timezone=True)),
)


class RentalEscalationRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._tenant_id = UUID(str(session.info["tenant_id"]))

    async def enqueue_due(self, *, now: datetime, limit: int) -> int:
        rental, outbox = RentalRecord, OutboxMessageRecord
        cutoff = now - ESCALATION_INTERVAL
        staff = (
            select(User.id)
            .where(
                User.tenant_id == self._tenant_id,
                User.is_active.is_(True),
                User.role.in_(("admin", "owner")),
            )
            .cte("staff")
        )
        recent_initial_alert = (
            select(outbox.entity_id)
            .where(
                outbox.tenant_id == rental.tenant_id,
                outbox.entity_id == rental.id,
                outbox.event_type == INITIAL_ALERT,
                outbox.channel.is_(None),
                outbox.created_at > cutoff,
            )
            .exists()
        )
        recent_escalation = (
            select(escalation.c.rental_id)
            .where(
                escalation.c.tenant_id == rental.tenant_id,
                escalation.c.rental_id == rental.id,
                escalation.c.created_at > cutoff,
            )
            .exists()
        )
        eligible = (
            rental.tenant_id == self._tenant_id,
            rental.status == OVERDUE,
            rental.end_time < cutoff,
            ~recent_initial_alert,
            ~recent_escalation,
        )
        due = list(
            await self._session.scalars(
                select(rental.id)
                .where(*eligible, select(staff.c.id).exists())
                .order_by(rental.end_time, rental.id)
                .limit(limit)
                .with_for_update(of=rental, skip_locked=True)
            )
        )
        if not due:
            return 0

        timestamp = literal(now, DateTime(timezone=True))
        # Recheck against a fresh snapshot after locking the rentals.
        claims = (
            insert(escalation)
            .from_select(
                ["id", "tenant_id", "rental_id", "created_at"],
                select(func.gen_random_uuid(), rental.tenant_id, rental.id, timestamp).where(
                    *eligible, rental.id.in_(due), select(staff.c.id).exists()
                ),
            )
            .returning(escalation.c.id, escalation.c.tenant_id)
            .cte("claims")
        )
        queued = await self._session.scalars(
            insert(outbox)
            .inline()
            .from_select(
                [
                    "tenant_id",
                    "entity_id",
                    "event_type",
                    "user_id",
                    "available_at",
                    "created_at",
                    "updated_at",
                ],
                select(
                    claims.c.tenant_id,
                    claims.c.id,
                    literal(OVERDUE_ESCALATION_EVENT),
                    staff.c.id,
                    timestamp,
                    timestamp,
                    timestamp,
                )
                .select_from(claims)
                .join(staff, literal(True)),
                include_defaults=False,
            )
            .returning(outbox.entity_id)
        )
        return len(set(queued.all()))

    async def can_deliver(self, message: OutboxMessage) -> bool:
        if message.event_type != OVERDUE_ESCALATION_EVENT:
            return True
        rental = RentalRecord
        now = func.clock_timestamp()
        overdue = (
            select(escalation.c.id)
            .join(
                rental,
                (rental.tenant_id == escalation.c.tenant_id)
                & (rental.id == escalation.c.rental_id),
            )
            .where(
                escalation.c.tenant_id == self._tenant_id,
                escalation.c.id == message.entity_id,
                escalation.c.created_at <= now,
                escalation.c.created_at > now - ESCALATION_INTERVAL,
                rental.status == OVERDUE,
                rental.end_time < now - ESCALATION_INTERVAL,
            )
        )
        return await self._session.scalar(overdue) is not None
