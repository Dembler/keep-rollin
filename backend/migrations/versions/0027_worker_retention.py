"""Persist overdue escalation and enable tenant-scoped file retention."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0027_worker_retention"
down_revision: str | None = "0026_password_reset_email_worker"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

TENANT = "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid"
GRANTS = (
    "SELECT (id, tenant_id, purpose, object_key, created_at, is_ready, is_purging, "
    "purge_retry_at), "
    'UPDATE (is_ready, is_purging, purge_retry_at), DELETE ON "file"',
    "SELECT (tenant_id, file_id) ON attachment, ticket_attachment",
    "SELECT (tenant_id, request_id, file_id), DELETE ON verification_document",
    "SELECT (tenant_id, id, reviewed_at) ON verification_request",
    "SELECT (id, tenant_id, rental_id, created_at), INSERT ON rental_overdue_escalation",
)
PURGE_ACTION = "verification.documents_purged"
PREVIOUS_ACTIONS = (
    "tenant.provisioned",
    "admin.created",
    "admin.deactivated",
    "user.deactivated",
    "settings.updated",
    "category.created",
    "category.updated",
    "category.characteristics_updated",
    "offer.created",
    "offer.updated",
    "offer.published",
    "lot.blocked",
    "lot.unblocked",
    "lot.status_changed",
    "verification.decided",
    "rental.booked",
    "rental.cancelled",
    "battery_stock.created",
    "battery_stock.updated",
    "battery_stock.deleted",
    "rental.closed",
    "rental.overdue",
    "ticket.created",
    "ticket.status_changed",
)


def _audit_constraint(actions: tuple[str, ...]) -> None:
    name = "ck_audit_log_action"
    op.drop_constraint(op.f(name), "audit_log", type_="check")
    op.execute(
        f"ALTER TABLE audit_log ADD CONSTRAINT {name} CHECK (action IN "
        f"({', '.join(map(repr, actions))}))"
    )


def upgrade() -> None:
    op.create_table(
        "rental_overdue_escalation",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("rental_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "rental_id"], ["rental.tenant_id", "rental.id"], ondelete="CASCADE"
        ),
    )
    op.execute("ALTER TABLE rental_overdue_escalation ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE rental_overdue_escalation FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY rental_overdue_escalation_tenant ON rental_overdue_escalation "
        f"USING ({TENANT}) WITH CHECK ({TENANT})"
    )
    op.create_index(
        "ix_rental_overdue_escalation_due",
        "rental_overdue_escalation",
        ["tenant_id", "rental_id", "created_at"],
    )
    op.create_index(
        "ix_rental_worker_overdue_end",
        "rental",
        ["tenant_id", "end_time", "id"],
        postgresql_where=sa.text("status = 'overdue'"),
    )
    op.create_index(
        "ix_outbox_message_initial_overdue",
        "outbox_message",
        ["tenant_id", "entity_id", "created_at"],
        postgresql_where=sa.text("event_type = 'rental.overdue.admin' AND channel IS NULL"),
    )
    op.create_index("ix_file_worker_tenant_created", "file", ["tenant_id", "created_at", "id"])
    op.add_column("file", sa.Column("purge_retry_at", sa.DateTime(timezone=True)))
    op.create_index(
        "ix_file_worker_claimed",
        "file",
        ["tenant_id", "created_at", "id"],
        postgresql_where=sa.text("is_purging IS TRUE"),
    )
    op.create_index(
        "ix_verification_request_worker_reviewed",
        "verification_request",
        ["tenant_id", "reviewed_at", "id"],
        postgresql_where=sa.text("reviewed_at IS NOT NULL"),
    )
    for grant in GRANTS:
        op.execute(f"GRANT {grant} TO keep_rollin_worker")
    _audit_constraint((*PREVIOUS_ACTIONS, PURGE_ACTION))


def downgrade() -> None:
    op.execute("ALTER TABLE audit_log NO FORCE ROW LEVEL SECURITY")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM audit_log WHERE action = '{PURGE_ACTION}') THEN
                RAISE EXCEPTION 'cannot downgrade with existing document purge audit history';
            END IF;
        END $$;
        """
    )
    op.execute("ALTER TABLE audit_log FORCE ROW LEVEL SECURITY")
    _audit_constraint(PREVIOUS_ACTIONS)
    for grant in reversed(GRANTS):
        op.execute(f"REVOKE {grant} FROM keep_rollin_worker")
    op.drop_index("ix_verification_request_worker_reviewed", table_name="verification_request")
    op.drop_index("ix_file_worker_claimed", table_name="file")
    op.drop_column("file", "purge_retry_at")
    op.drop_index("ix_file_worker_tenant_created", table_name="file")
    op.drop_index("ix_outbox_message_initial_overdue", table_name="outbox_message")
    op.drop_index("ix_rental_worker_overdue_end", table_name="rental")
    op.drop_table("rental_overdue_escalation")
