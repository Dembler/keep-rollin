import asyncio
import os
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Select, event, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import ORMExecuteState

from app.models import User
from app.notification_email_job import SmtpSettings, create_email_job
from src.application.services.uploads import PreparedUpload, StorageUnavailableError
from src.domain.entities.notification_preferences import OVERDUE_ESCALATION_EVENT
from src.infrastructure.email import RenderedEmail, SmtpEmailSender
from src.infrastructure.postgres.models.audit_log_record import AuditLogRecord
from src.infrastructure.postgres.models.file_record import AttachmentRecord, FileRecord
from src.infrastructure.postgres.models.outbox_message_record import OutboxMessageRecord
from src.infrastructure.postgres.models.tenant_settings_record import TenantSettingsRecord
from src.infrastructure.postgres.models.verification_request_record import (
    VerificationDocumentRecord,
    VerificationRequestRecord,
)
from src.infrastructure.postgres.repositories.file_repository import FileRepository
from src.infrastructure.postgres.repositories.outbox_repository import OutboxRepository
from src.infrastructure.postgres.repositories.rental_escalation_repository import (
    RentalEscalationRepository,
)
from src.infrastructure.postgres.repositories.worker_retention_repository import (
    PURGE_RETRY,
    WorkerRetentionRepository,
)
from tests.api.test_files_api import FakeUploadStorage
from tests.api.test_rental_reads_api import _create_rental
from tests.infrastructure.test_push_routing import push_jobs
from tests.infrastructure.test_worker_maintenance_repository import (
    Site,
    database,  # noqa: F401
    sites,  # noqa: F401
    worker_session,
)

pytestmark = pytest.mark.skipif(not os.getenv("DATABASE_URL"), reason="PostgreSQL is required")
DAY = timedelta(days=1)
NOW = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=2)


def staff(site: Site, *, role: str = "admin", active: bool = True) -> User:
    id_ = uuid4()
    return User(
        id=id_,
        tenant_id=site.tenant_id,
        name=role,
        email=f"{id_}@example.test",
        role=role,
        is_active=active,
    )


async def test_escalation_is_rolling_transactional_and_staff_only(
    database: async_sessionmaker[AsyncSession],  # noqa: F811
    sites: tuple[Site, Site],  # noqa: F811
) -> None:
    site, other = sites
    admin, owner, inactive, foreign = (
        staff(site),
        staff(site, role="owner"),
        staff(site, active=False),
        staff(other),
    )
    async with database.begin() as session:
        session.add_all([admin, owner, inactive, foreign])
        rental = await _create_rental(
            session,
            renter=site.actor,
            variant=site.variant,
            start=NOW - DAY - timedelta(hours=2),
            status="overdue",
        )
        await _create_rental(
            session,
            renter=other.actor,
            variant=other.variant,
            start=NOW - 3 * DAY,
            status="overdue",
        )
        session.add(
            OutboxMessageRecord(
                tenant_id=site.tenant_id,
                event_type="rental.overdue.admin",
                entity_id=rental.id,
                user_id=admin.id,
                created_at=NOW - DAY + timedelta(hours=1),
            )
        )

    async def enqueue(at: datetime) -> int:
        async with worker_session(database, site) as session:
            return await RentalEscalationRepository(session).enqueue_due(now=at, limit=1)

    assert await enqueue(NOW) == 0
    assert await enqueue(NOW + timedelta(minutes=59)) == 0
    first = NOW + timedelta(hours=1)
    assert sorted(await asyncio.gather(enqueue(first), enqueue(first))) == [0, 1]
    assert await enqueue(first + DAY - timedelta(microseconds=1)) == 0
    async with worker_session(database, site) as session:
        repo = RentalEscalationRepository(session)
        assert await repo.enqueue_due(now=first + DAY, limit=1) == 1
        await session.rollback()
    assert await enqueue(first + DAY) == 1

    async with database.begin() as session:
        messages = (
            await session.scalars(
                select(OutboxMessageRecord).where(
                    OutboxMessageRecord.event_type == OVERDUE_ESCALATION_EVENT
                )
            )
        ).all()
        assert len(messages) == 4
        for at in (first, first + DAY):
            round_messages = [msg for msg in messages if msg.created_at == at]
            assert {msg.tenant_id for msg in round_messages} == {site.tenant_id}
            assert {msg.user_id for msg in round_messages} == {admin.id, owner.id}
            assert len({msg.entity_id for msg in round_messages}) == 1
        assert len({msg.entity_id for msg in messages}) == 2

    async with worker_session(database, site) as session:
        outbox = OutboxRepository(session, event_types=frozenset({OVERDUE_ESCALATION_EVENT}))
        claimed = await outbox.claim_due(now=first, limit=10)
        assert len(claimed) == 2
        assert await RentalEscalationRepository(session).can_deliver(claimed[0])

    async with database.begin() as session:
        (await session.get_one(type(rental), rental.id)).status = "completed"
    assert await enqueue(first + 2 * DAY) == 0
    async with worker_session(database, site) as session:
        assert not await RentalEscalationRepository(session).can_deliver(claimed[0])


@pytest.mark.parametrize("push_enabled", (True, False))
async def test_overdue_alert_uses_existing_staff_delivery_rules(
    database: async_sessionmaker[AsyncSession],  # noqa: F811
    sites: tuple[Site, Site],  # noqa: F811
    push_enabled: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    site, _ = sites
    admin = staff(site)
    admin.notification_preferences = {"push_enabled": False}
    async with database.begin() as session:
        session.add(admin)
        await _create_rental(
            session,
            renter=site.actor,
            variant=site.variant,
            start=NOW - 3 * DAY,
            status="overdue",
        )
    async with worker_session(database, site) as session:
        assert await RentalEscalationRepository(session).enqueue_due(now=NOW, limit=1) == 1

    sent: list[tuple[str, RenderedEmail]] = []

    async def fake_send(
        self: SmtpEmailSender, *, recipient: str, email: RenderedEmail, message_id: UUID
    ) -> None:
        sent.append((recipient, email))

    monkeypatch.setattr(SmtpEmailSender, "send", fake_send)
    if push_enabled:
        route = push_jobs()["notification_routing"]
        async with worker_session(database, site) as session:
            assert await route(session, NOW, 10, "route") == 1
        async with database() as session:
            channels = await session.scalars(
                select(OutboxMessageRecord.channel).where(
                    OutboxMessageRecord.tenant_id == site.tenant_id,
                    OutboxMessageRecord.event_type == OVERDUE_ESCALATION_EVENT,
                )
            )
            assert set(channels) == {None, "email", "push"}

    smtp = create_email_job(
        SmtpSettings(host="example.test", from_address="notices@example.test", _env_file=None),
        push_routing_enabled=push_enabled,
    )
    assert smtp is not None
    async with worker_session(database, site) as session:
        assert await smtp(session, NOW, 10, "delivery") == 1
    assert len(sent) == 1
    recipient, message = sent[0]
    assert recipient == admin.email
    assert message.subject == "Аренда всё ещё просрочена"


async def upload(
    session: AsyncSession,
    storage: FakeUploadStorage,
    site: Site,
    *,
    created: datetime,
    purpose: str = "verification_passport",
) -> FileRecord:
    id_ = uuid4()
    key = f"{site.tenant_id}/{id_}.jpg"
    public = purpose == "lot_photo"
    await storage.put(key, PreparedUpload(b"fixture", "image/jpeg", ".jpg"), public=public)
    row = FileRecord(
        id=id_,
        tenant_id=site.tenant_id,
        uploaded_by=site.actor.id,
        purpose=purpose,
        object_key=key,
        content_type="image/jpeg",
        size_bytes=7,
        public_url=storage.public_url(key) if public else None,
        is_ready=True,
        created_at=created,
    )
    session.add(row)
    return row


async def request_for(
    session: AsyncSession,
    site: Site,
    file: FileRecord,
    *,
    reviewer: User,
    reviewed: datetime | None,
) -> UUID:
    id_ = uuid4()
    session.add(
        VerificationRequestRecord(
            id=id_,
            tenant_id=site.tenant_id,
            user_id=site.actor.id,
            status="rejected" if reviewed else "pending",
            passport_enc="original encrypted text",
            reviewed_at=reviewed,
            reviewed_by=reviewer.id if reviewed else None,
            admin_comment="Decision history" if reviewed else None,
        )
    )
    await session.flush()
    session.add(
        VerificationDocumentRecord(
            tenant_id=site.tenant_id, request_id=id_, file_id=file.id, purpose=file.purpose
        )
    )
    return id_


async def test_orphan_claim_rechecks_attachment_committed_during_selection(
    database: async_sessionmaker[AsyncSession],  # noqa: F811
    sites: tuple[Site, Site],  # noqa: F811
) -> None:
    site, _ = sites
    storage = FakeUploadStorage()
    async with database.begin() as session:
        photo = await upload(session, storage, site, created=NOW - 2 * DAY, purpose="lot_photo")

    lock_key = photo.id.int % (2**31)
    waiting_for_lock = text(
        "SELECT EXISTS (SELECT FROM pg_locks "
        "WHERE pid = :pid AND locktype = 'advisory' AND NOT granted)"
    )
    gated = False

    def gate_first_select(state: ORMExecuteState) -> None:
        nonlocal gated
        if not gated:
            statement = state.statement
            assert isinstance(statement, Select)
            gate = select(func.pg_advisory_xact_lock(lock_key)).scalar_subquery()
            state.statement = statement.where(gate.is_not(None))
            gated = True

    async with worker_session(database, site) as worker:
        worker_pid = await worker.scalar(select(func.pg_backend_pid()))
        event.listen(worker.sync_session, "do_orm_execute", gate_first_select)
        async with asyncio.TaskGroup() as group, database.begin() as writer:
            writer.info["tenant_id"] = site.tenant_id
            await writer.execute(select(func.pg_advisory_xact_lock(lock_key)))
            claim = group.create_task(
                WorkerRetentionRepository(worker).claim_orphans(now=NOW, limit=1)
            )
            # PostgreSQL has taken the SELECT snapshot once its InitPlan waits here.
            async with asyncio.timeout(5):
                while not await writer.scalar(waiting_for_lock, {"pid": worker_pid}):  # noqa: ASYNC110
                    await asyncio.sleep(0.01)
            await FileRepository(writer).set_lot_photos(lot_id=site.lot_id, file_ids=[photo.id])
        assert claim.result() == 0

    async with database() as session:
        file = await session.get_one(FileRecord, photo.id)
        assert file.is_ready and not file.is_purging
        assert await session.get(AttachmentRecord, (site.lot_id, photo.id)) is not None


async def test_storage_deletion_releases_claims_with_current_links(
    database: async_sessionmaker[AsyncSession],  # noqa: F811
    sites: tuple[Site, Site],  # noqa: F811
) -> None:
    site, _ = sites

    class TrackingStorage(FakeUploadStorage):
        def __init__(self) -> None:
            super().__init__()
            self.deleted: list[str] = []

        async def delete(self, key: str, *, public: bool) -> None:
            self.deleted.append(key)
            await super().delete(key, public=public)

    storage = TrackingStorage()
    async with database.begin() as session:
        session.info["tenant_id"] = site.tenant_id
        admin = staff(site)
        session.add_all(
            [
                admin,
                TenantSettingsRecord(
                    tenant_id=site.tenant_id, policies={"verification_docs_retention_days": 30}
                ),
            ]
        )
        shared = await upload(session, storage, site, created=NOW - 50 * DAY)
        retained = await upload(session, storage, site, created=NOW - 49 * DAY)
        photo = await upload(session, storage, site, created=NOW - 48 * DAY, purpose="lot_photo")
        orphan = await upload(session, storage, site, created=NOW - 2 * DAY, purpose="lot_photo")
        old = await request_for(session, site, shared, reviewer=admin, reviewed=NOW - 70 * DAY)
        recent = await request_for(session, site, retained, reviewer=admin, reviewed=NOW - 31 * DAY)

    async with worker_session(database, site) as worker:
        repo = WorkerRetentionRepository(worker)
        assert await repo.expire_verification_documents(now=NOW, limit=10, trace_id="claim") == 2

    async with database.begin() as session:
        session.info["tenant_id"] = site.tenant_id
        settings = await session.get_one(TenantSettingsRecord, site.tenant_id)
        settings.policies = {"verification_docs_retention_days": 60}
        # Reproduce legacy false claims for an active document and public photo.
        pending = await request_for(session, site, shared, reviewer=admin, reviewed=None)
        await FileRepository(session).set_lot_photos(lot_id=site.lot_id, file_ids=[photo.id])
        for file_id in (photo.id, orphan.id):
            file = await session.get_one(FileRecord, file_id)
            file.is_purging, file.is_ready = True, False

    for expected in (1, 1, 1, 1, 0):
        async with worker_session(database, site) as worker:
            repo = WorkerRetentionRepository(worker)
            assert await repo.delete_claimed(storage, now=NOW, trace_id="delete") == expected
    assert storage.deleted == [orphan.object_key]

    async with worker_session(database, site) as worker:
        repo = WorkerRetentionRepository(worker)
        assert await repo.expire_verification_documents(now=NOW, limit=10, trace_id="expiry") == 1
    async with database() as session:
        for file_id in (shared.id, retained.id, photo.id):
            file = await session.get_one(FileRecord, file_id)
            assert not file.is_purging and not file.is_ready
        assert await session.get(FileRecord, orphan.id) is None
        assert await session.get(AttachmentRecord, (site.lot_id, photo.id)) is not None
        links = set(
            await session.scalars(
                select(VerificationDocumentRecord.request_id).where(
                    VerificationDocumentRecord.tenant_id == site.tenant_id
                )
            )
        )
        assert links == {pending, recent}
        assert (await session.get_one(VerificationRequestRecord, old)).status == "rejected"
        recent_request = await session.get_one(VerificationRequestRecord, recent)
        assert recent_request.reviewed_at == NOW - 31 * DAY
        audit = await session.scalar(
            select(AuditLogRecord).where(AuditLogRecord.tenant_id == site.tenant_id)
        )
        assert audit is not None and audit.entity_id == old and audit.metadata_json == {"count": 1}


async def test_retention_claims_then_retries_without_losing_history(
    database: async_sessionmaker[AsyncSession],  # noqa: F811
    sites: tuple[Site, Site],  # noqa: F811
) -> None:
    site, other = sites

    class SelectiveStorageFailure(FakeUploadStorage):
        failed_key: str | None = None

        async def delete(self, key: str, *, public: bool) -> None:
            if key == self.failed_key:
                raise StorageUnavailableError("fixture delete failure")
            await super().delete(key, public=public)

    storage = SelectiveStorageFailure()
    async with database.begin() as session:
        admin, foreign_admin = staff(site), staff(other)
        session.add_all(
            [
                admin,
                foreign_admin,
                TenantSettingsRecord(
                    tenant_id=site.tenant_id, policies={"verification_docs_retention_days": 30}
                ),
            ]
        )
        stale = await upload(session, storage, site, created=NOW - 40 * DAY)
        reused = await upload(session, storage, site, created=NOW - 40 * DAY)
        younger = await upload(session, storage, site, created=NOW - 40 * DAY)
        foreign = await upload(session, storage, other, created=NOW - 100 * DAY)
        orphan = await upload(session, storage, site, created=NOW - 2 * DAY, purpose="lot_photo")
        new_orphan = await upload(session, storage, site, created=NOW - DAY, purpose="lot_photo")
        stale_request = await request_for(
            session, site, stale, reviewer=admin, reviewed=NOW - 30 * DAY
        )
        previous = await request_for(session, site, reused, reviewer=admin, reviewed=NOW - 31 * DAY)
        pending = await request_for(session, site, reused, reviewer=admin, reviewed=None)
        recent = await request_for(session, site, younger, reviewer=admin, reviewed=NOW - 29 * DAY)
        await request_for(session, other, foreign, reviewer=foreign_admin, reviewed=NOW - 95 * DAY)

    async with worker_session(database, site) as session:
        repo = WorkerRetentionRepository(session)
        assert await repo.claim_orphans(now=NOW, limit=1) == 1
    async with worker_session(database, site) as session:
        repo = WorkerRetentionRepository(session)
        assert await repo.claim_orphans(now=NOW, limit=1) == 0
        assert await repo.expire_verification_documents(now=NOW, limit=100, trace_id="claim") == 2

    storage.failed_key = stale.object_key
    for result in (1, 1, 0):
        async with worker_session(database, site) as session:
            assert (
                await WorkerRetentionRepository(session).delete_claimed(
                    storage, now=NOW, trace_id="failed"
                )
                == result
            )
    async with database() as session:
        assert (await session.get_one(FileRecord, stale.id)).is_purging
        assert await session.get(FileRecord, orphan.id) is None
        history = await session.get_one(VerificationRequestRecord, stale_request)
        assert history.status == "rejected"
        assert (
            await session.scalar(
                select(AuditLogRecord.id).where(AuditLogRecord.entity_id == stale_request)
            )
            is None
        )

    storage.failed_key = None
    async with worker_session(database, site) as session:
        assert (
            await WorkerRetentionRepository(session).delete_claimed(
                storage, now=NOW + PURGE_RETRY, trace_id="rollback"
            )
            == 1
        )
        await session.rollback()
    assert (False, stale.object_key) not in storage.objects
    async with database() as session:
        assert (await session.get_one(FileRecord, stale.id)).is_purging
        assert (
            await session.scalar(
                select(AuditLogRecord.id).where(AuditLogRecord.entity_id == stale_request)
            )
            is None
        )

    for at, result in (
        (NOW + PURGE_RETRY - timedelta(microseconds=1), 0),
        (NOW + PURGE_RETRY, 1),
        (NOW + PURGE_RETRY, 0),
    ):
        async with worker_session(database, site) as session:
            assert (
                await WorkerRetentionRepository(session).delete_claimed(
                    storage, now=at, trace_id="purge"
                )
                == result
            )
    async with worker_session(database, site) as session:
        assert (
            await WorkerRetentionRepository(session).expire_verification_documents(
                now=NOW, limit=100, trace_id="rerun"
            )
            == 0
        )

    assert set(storage.objects) == {
        (False, reused.object_key),
        (False, younger.object_key),
        (False, foreign.object_key),
        (True, new_orphan.object_key),
    }
    async with database() as session:
        assert await session.get(FileRecord, stale.id) is None
        assert await session.get(FileRecord, orphan.id) is None
        request = (
            await session.scalars(
                select(VerificationRequestRecord).where(
                    VerificationRequestRecord.id == stale_request
                )
            )
        ).one()
        assert (request.reviewed_at, request.reviewed_by, request.admin_comment) == (
            NOW - 30 * DAY,
            admin.id,
            "Decision history",
        )
        links = set(
            await session.scalars(
                select(VerificationDocumentRecord.request_id).where(
                    VerificationDocumentRecord.tenant_id == site.tenant_id
                )
            )
        )
        assert links == {pending, recent}
        logs = (
            await session.scalars(
                select(AuditLogRecord).where(AuditLogRecord.tenant_id == site.tenant_id)
            )
        ).all()
        assert {log.entity_id for log in logs} == {stale_request, previous}
        assert len(logs) == 2
        for log in logs:
            assert log.action == "verification.documents_purged"
            assert log.actor_id is None and log.actor_role == "system"
            assert log.metadata_json == {"count": 1}
