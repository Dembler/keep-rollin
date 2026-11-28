import logging
from collections import Counter
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import DateTime, and_, column, delete, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import load_only
from sqlalchemy.sql.elements import ColumnElement

from src.application.services.audit import AuditWriter
from src.application.services.uploads import StorageUnavailableError, UploadStorage
from src.domain.entities.tenant_profile import TenantPolicies
from src.infrastructure.postgres.models.file_record import AttachmentRecord, FileRecord
from src.infrastructure.postgres.models.tenant_settings_record import TenantSettingsRecord
from src.infrastructure.postgres.models.ticket_record import TicketAttachmentRecord
from src.infrastructure.postgres.models.verification_request_record import (
    VerificationDocumentRecord,
    VerificationRequestRecord,
)
from src.infrastructure.postgres.repositories.audit_repository import AuditRepository
from src.infrastructure.postgres.repositories.file_repository import FileRepository

logger = logging.getLogger(__name__)
PURGE_RETRY = timedelta(minutes=5)
PURGE_RETRY_AT = column("purge_retry_at", DateTime(timezone=True))
DEFER_PURGE = text(
    "UPDATE file SET purge_retry_at = :retry_at WHERE tenant_id = :tenant_id AND id = :file_id"
)
RELEASE_PURGE = text(
    "UPDATE file SET is_purging = FALSE, purge_retry_at = NULL "
    "WHERE tenant_id = :tenant_id AND id = :file_id"
)


class WorkerRetentionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._tenant_id = UUID(str(session.info["tenant_id"]))

    async def claim_orphans(self, *, now: datetime, limit: int) -> int:
        candidates = await FileRepository(self._session).lock_orphans(
            now - timedelta(hours=24), limit=limit, tenant_id=self._tenant_id, unclaimed_only=True
        )
        for file in candidates:
            file.is_ready = False
            file.is_purging = True
        return len(candidates)

    async def expire_verification_documents(
        self, *, now: datetime, limit: int, trace_id: str
    ) -> int:
        cutoff = await self._verification_cutoff(now)
        file, document = FileRecord, VerificationDocumentRecord
        expired_links = self._expired_links(cutoff)
        candidates = (
            await self._session.scalars(
                select(file)
                .options(load_only(file.id, file.is_ready, file.is_purging))
                .where(
                    file.tenant_id == self._tenant_id,
                    file.id.in_(select(document.file_id).where(*expired_links)),
                    file.is_purging.is_(False),
                    file.purpose.in_(
                        (
                            "verification_passport",
                            "verification_registration",
                            "verification_selfie",
                        )
                    ),
                )
                .order_by(file.id)
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
        ).all()
        if not candidates:
            return 0

        # Creation locks the same file row. After acquiring it, check for links
        # committed since the first statement and keep every unexpired reference.
        live_files = set(
            await self._session.scalars(
                select(file.id).where(
                    file.tenant_id == self._tenant_id,
                    file.id.in_([row.id for row in candidates]),
                    self._has_live_links(cutoff),
                )
            )
        )
        for row in candidates:
            if row.id not in live_files:
                row.is_ready = False
                row.is_purging = True
        # A retained object can still be unlinked from the old requests.
        if live_files:
            await self._unlink_and_audit(
                document.file_id.in_(live_files), *expired_links, now=now, trace_id=trace_id
            )
        return len(candidates)

    async def _verification_cutoff(self, now: datetime) -> datetime:
        policies = await self._session.scalar(
            select(TenantSettingsRecord.policies).where(
                TenantSettingsRecord.tenant_id == self._tenant_id
            )
        )
        retention = TenantPolicies.from_mapping(policies or {}).verification_docs_retention_days
        return now - timedelta(days=retention)

    def _expired_links(self, cutoff: datetime) -> tuple[ColumnElement[bool], ...]:
        document, request = VerificationDocumentRecord, VerificationRequestRecord
        reviewed = select(request.id).where(
            request.tenant_id == self._tenant_id, request.reviewed_at <= cutoff
        )
        return document.tenant_id == self._tenant_id, document.request_id.in_(reviewed)

    def _has_live_links(self, cutoff: datetime) -> ColumnElement[bool]:
        file, document = FileRecord, VerificationDocumentRecord
        tenant, expired = self._expired_links(cutoff)
        return (
            select(document.file_id).where(tenant, document.file_id == file.id, ~expired).exists()
            | select(AttachmentRecord.file_id)
            .where(
                AttachmentRecord.tenant_id == self._tenant_id, AttachmentRecord.file_id == file.id
            )
            .exists()
            | select(TicketAttachmentRecord.file_id)
            .where(
                TicketAttachmentRecord.tenant_id == self._tenant_id,
                TicketAttachmentRecord.file_id == file.id,
            )
            .exists()
        )

    async def delete_claimed(self, storage: UploadStorage, *, now: datetime, trace_id: str) -> int:
        file = FileRecord
        claimed = await self._session.execute(
            select(file.id, file.object_key, file.purpose)
            .where(
                file.tenant_id == self._tenant_id,
                file.is_purging.is_(True),
                or_(PURGE_RETRY_AT.is_(None), now >= PURGE_RETRY_AT),
            )
            .order_by(file.created_at, file.id)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        candidate = claimed.one_or_none()
        if candidate is None:
            return 0
        file_id, object_key, purpose = candidate
        file_params = {"tenant_id": self._tenant_id, "file_id": file_id}
        cutoff = await self._verification_cutoff(now)
        live = await self._session.scalar(
            select(file.id).where(
                file.tenant_id == self._tenant_id,
                file.id == file_id,
                self._has_live_links(cutoff),
            )
        )
        if live is not None:
            # A stale claim may predate this check, or follow an ambiguous storage
            # response. Keep its links, and leave readiness disabled because an
            # earlier attempt might already have removed the object.
            await self._session.execute(RELEASE_PURGE, file_params)
            logger.warning(
                "worker storage deletion claim no longer eligible",
                extra={"tenant_id": self._tenant_id, "trace_id": trace_id},
            )
            return 1
        # The claim is durable before the storage call. If deletion or commit
        # fails, the next transaction can delete the same immutable key again.
        try:
            await storage.delete(object_key, public=purpose == "lot_photo")
        except StorageUnavailableError:
            await self._session.execute(DEFER_PURGE, {**file_params, "retry_at": now + PURGE_RETRY})
            logger.warning(
                "worker storage deletion deferred",
                extra={"tenant_id": self._tenant_id, "trace_id": trace_id},
            )
            return 1
        document = VerificationDocumentRecord
        await self._unlink_and_audit(document.file_id == file_id, now=now, trace_id=trace_id)
        return int(await FileRepository(self._session).delete_claimed_orphan(file_id))

    async def _unlink_and_audit(
        self, *predicates: ColumnElement[bool], now: datetime, trace_id: str
    ) -> None:
        document = VerificationDocumentRecord
        removed = await self._session.scalars(
            delete(document)
            .where(and_(document.tenant_id == self._tenant_id, *predicates))
            .returning(document.request_id)
            .execution_options(synchronize_session=False)
        )
        audit = AuditWriter(AuditRepository(self._session), tenant_id=self._tenant_id)
        for request_id, count in Counter(removed).items():
            await audit.record(
                action="verification.documents_purged",
                actor_id=None,
                actor_role="system",
                entity_type="verification_request",
                entity_id=request_id,
                metadata={"count": count},
                request_id=trace_id,
                created_at=now,
            )
