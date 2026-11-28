"""Guard tenant-bound tables, including tables added by later migrations."""

import os
from uuid import uuid4

import pytest
from sqlalchemy import text

from app.db import configure_session, create_engine, create_session_factory

DATABASE_URL = os.getenv("DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="PostgreSQL integration test")

TENANT_TABLES = text(
    """
    SELECT c.relname, c.relrowsecurity,
        EXISTS (
            SELECT 1 FROM pg_policy p
            WHERE p.polrelid = c.oid
                AND p.polcmd IN ('*', 'r')
                AND pg_get_expr(p.polqual, p.polrelid) LIKE '%app.tenant_id%'
                AND (0 = ANY(p.polroles) OR EXISTS (
                    SELECT 1 FROM pg_roles r
                    WHERE r.oid = ANY(p.polroles)
                      AND pg_has_role(:role, r.oid, 'USAGE')
                ))
        ) AS has_tenant_read_policy,
        has_column_privilege(:role, c.oid, a.attnum, 'SELECT') AS can_select
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_attribute a ON a.attrelid = c.oid
       AND a.attname = 'tenant_id' AND NOT a.attisdropped
     WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
     ORDER BY c.relname
    """
)


@pytest.mark.parametrize("role", ["keep_rollin_app", "keep_rollin_worker"])
async def test_tenant_tables_have_row_security_and_hide_unknown_tenants(role: str) -> None:
    assert DATABASE_URL is not None
    engine = create_engine(DATABASE_URL)
    sessions = create_session_factory(engine)
    try:
        async with sessions() as session:
            rows = (await session.execute(TENANT_TABLES, {"role": role})).all()
            assert len(rows) >= 25
            protected_role = await session.scalar(
                text("SELECT NOT (rolsuper OR rolbypassrls) FROM pg_roles WHERE rolname = :role"),
                {"role": role},
            )
            assert protected_role
        bad_tables = [
            row.relname
            for row in rows
            if not row.relrowsecurity or (row.can_select and not row.has_tenant_read_policy)
        ]
        assert not bad_tables, f"Tenant tables without applicable RLS: {bad_tables}"

        async with sessions.begin() as session:
            configure_session(session, tenant_id=uuid4(), database_role=role)
            assert await session.scalar(text("SELECT current_user")) == role
            for table in [row.relname for row in rows if row.can_select]:
                quoted = engine.dialect.identifier_preparer.quote(table)
                active = await session.scalar(
                    text("SELECT row_security_active(CAST(:relation AS regclass))"),
                    {"relation": f"public.{quoted}"},
                )
                assert active, f"Role {role} bypassed RLS on {table}"
                count = await session.scalar(text(f"SELECT COUNT(tenant_id) FROM public.{quoted}"))
                assert count == 0, f"Unexpected rows visible in {table}"
    finally:
        await engine.dispose()
