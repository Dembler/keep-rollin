"""Maintain sparse per-lot, tenant-local day and month aggregates for analytics."""

from alembic import op

revision: str = "0028_analytics_aggregates"
down_revision: str | None = "0027_worker_retention"
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None

TENANT_POLICY = "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid"


def upgrade() -> None:
    # Match the order used by tenant deletion when taking the migration writer locks.
    op.execute("LOCK TABLE tenant, rental IN SHARE ROW EXCLUSIVE MODE")
    # The existing overlap index has lot_id between tenant_id and the range.
    # Fleet-wide partial days have no lot predicate.
    op.execute("""
        CREATE INDEX ix_rental_analytics_fleet_usage ON rental
        USING gist (tenant_id, tstzrange(start_time, end_time, '[)'))
        WHERE status IN ('active', 'overdue', 'completed')
    """)
    op.execute("""
        CREATE TABLE analytics_rental_day (
            tenant_id uuid NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
            lot_id uuid NOT NULL,
            day date NOT NULL,
            revenue_minor numeric NOT NULL,
            rentals_count bigint NOT NULL,
            cancelled_count bigint NOT NULL,
            overdue_count bigint NOT NULL,
            occupied_us bigint NOT NULL,
            PRIMARY KEY (tenant_id, day, lot_id)
        )
    """)
    op.create_index(
        "ix_analytics_rental_day_lot", "analytics_rental_day", ["tenant_id", "lot_id", "day"]
    )
    op.execute("""
        CREATE TABLE analytics_rental_month (LIKE analytics_rental_day INCLUDING ALL)
    """)
    op.create_foreign_key(
        "fk_analytics_rental_month_tenant",
        "analytics_rental_month",
        "tenant",
        ["tenant_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.execute("""
        CREATE TABLE analytics_fleet_day (
            tenant_id uuid NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
            day date NOT NULL,
            revenue_minor numeric NOT NULL,
            rentals_count bigint NOT NULL,
            cancelled_count bigint NOT NULL,
            occupied_us numeric NOT NULL,
            PRIMARY KEY (tenant_id, day)
        )
    """)
    op.execute("""
        CREATE TABLE analytics_refresh_lock (
            tenant_id uuid PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE
        )
    """)
    for table in ("analytics_rental_day", "analytics_rental_month", "analytics_fleet_day"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"""
            CREATE POLICY {table}_tenant ON {table}
            FOR SELECT TO keep_rollin_app USING ({TENANT_POLICY})
        """)
    op.execute("ALTER TABLE analytics_refresh_lock ENABLE ROW LEVEL SECURITY")
    op.execute("""
        GRANT SELECT ON analytics_rental_day, analytics_rental_month, analytics_fleet_day
        TO keep_rollin_app
    """)

    # A repeated midnight is resolved to its earlier fold. Keep this operation
    # shared between the materialization and the report's calendar.
    op.execute("""
        CREATE FUNCTION public.analytics_day_start(tz text, day date)
        RETURNS timestamptz LANGUAGE sql STABLE STRICT PARALLEL SAFE AS $$
            SELECT CASE WHEN timezone(tz, earlier) = day::timestamp
                        THEN LEAST(midnight, earlier) ELSE midnight END
            FROM (
                SELECT timezone(tz, day::timestamp) AS midnight,
                       timezone(tz, (day - 1)::timestamp) + interval '24 hours' AS earlier
            ) candidates
        $$
    """)

    # A tenant lock row is updated even if already present. At READ COMMITTED
    # the next command sees writes committed by the previous holder. Stricter
    # isolation instead detects overlapping refreshes as serialization failures.
    op.execute("""
        CREATE FUNCTION public.analytics_lock_refresh(target_tenant uuid)
        RETURNS void LANGUAGE sql AS $$
            INSERT INTO public.analytics_refresh_lock (tenant_id) VALUES (target_tenant)
            ON CONFLICT (tenant_id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id
        $$
    """)
    op.execute("""
        CREATE FUNCTION public.analytics_refresh_days(
            target_tenant uuid, target_lots uuid[], changed_from timestamptz, changed_to timestamptz
        ) RETURNS void LANGUAGE plpgsql SET plan_cache_mode = force_custom_plan AS $$
        DECLARE
            tz text;
            first_day date;
            last_day date;
            first_start timestamptz;
            last_end timestamptz;
            first_month date;
            next_month date;
        BEGIN
            SELECT timezone INTO tz FROM public.tenant WHERE id = target_tenant;
            IF NOT FOUND THEN
                RETURN;
            END IF;
            IF changed_from IS NOT NULL THEN
                -- A timezone transition may shift a boundary into an adjacent civil day.
                first_day := timezone(tz, changed_from)::date - 1;
                last_day := timezone(tz, changed_to)::date + 1;
                first_start := public.analytics_day_start(tz, first_day);
                last_end := public.analytics_day_start(tz, last_day + 1);
                first_month := date_trunc('month', first_day::timestamp)::date;
                next_month := (date_trunc('month', last_day::timestamp) + interval '1 month')::date;
            END IF;

            -- Keep the fleet totals incremental when refreshing a subset of lots.
            UPDATE public.analytics_fleet_day f SET
                revenue_minor = f.revenue_minor - delta.revenue_minor,
                rentals_count = f.rentals_count - delta.rentals_count,
                cancelled_count = f.cancelled_count - delta.cancelled_count,
                occupied_us = f.occupied_us - delta.occupied_us
            FROM (
                SELECT day, SUM(revenue_minor) AS revenue_minor,
                       SUM(rentals_count) AS rentals_count, SUM(cancelled_count) AS cancelled_count,
                       SUM(occupied_us) AS occupied_us
                FROM public.analytics_rental_day a
                WHERE a.tenant_id = target_tenant
                  AND (target_lots IS NULL OR a.lot_id = ANY(target_lots))
                  AND (first_day IS NULL OR a.day BETWEEN first_day AND last_day)
                GROUP BY day
            ) delta
            WHERE f.tenant_id = target_tenant AND f.day = delta.day;

            DELETE FROM public.analytics_rental_day a WHERE a.tenant_id = target_tenant
                AND (target_lots IS NULL OR a.lot_id = ANY(target_lots))
                AND (first_day IS NULL OR a.day BETWEEN first_day AND last_day);

            INSERT INTO public.analytics_rental_day
                (tenant_id, lot_id, day, revenue_minor, rentals_count, cancelled_count,
                 overdue_count, occupied_us)
            WITH starts AS (
                SELECT r.lot_id, timezone(tz, r.start_time)::date AS day,
                       COALESCE(SUM(r.price_minor) FILTER (
                           WHERE r.status IN ('active', 'overdue', 'completed')
                       ), 0) AS revenue_minor,
                       COUNT(*) AS rentals_count,
                       COUNT(*) FILTER (WHERE r.status = 'cancelled') AS cancelled_count,
                       COUNT(*) FILTER (WHERE r.status = 'overdue') AS overdue_count
                FROM public.rental r
                WHERE r.tenant_id = target_tenant
                  AND (target_lots IS NULL OR r.lot_id = ANY(target_lots))
                  AND (first_day IS NULL OR (
                      r.start_time >= first_start - interval '24 hours'
                      AND r.start_time < last_end + interval '24 hours'
                  ))
                GROUP BY r.lot_id, 2
            ), coverage AS (
                SELECT r.lot_id, range_agg(tstzrange(
                    CASE WHEN first_day IS NULL THEN r.start_time
                         ELSE GREATEST(first_start, r.start_time) END,
                    CASE WHEN first_day IS NULL THEN r.end_time
                         ELSE LEAST(last_end, r.end_time) END, '[)'
                )) AS occupied
                FROM public.rental r
                WHERE r.tenant_id = target_tenant
                  AND (target_lots IS NULL OR r.lot_id = ANY(target_lots))
                  AND r.status IN ('active', 'overdue', 'completed')
                  AND (first_day IS NULL OR tstzrange(r.start_time, r.end_time, '[)')
                       && tstzrange(first_start, last_end, '[)'))
                GROUP BY r.lot_id
            ), segments AS (
                SELECT c.lot_id, lower(segment) AS starts, upper(segment) AS ends,
                       timezone(tz, lower(segment))::date AS first,
                       timezone(tz, upper(segment) - interval '1 microsecond')::date AS last
                FROM coverage c CROSS JOIN LATERAL unnest(c.occupied) AS segment
            ), usage AS (
                SELECT lot_id, d.day, (EXTRACT(EPOCH FROM SUM(
                    LEAST(s.ends, b.ends) - GREATEST(s.starts, b.starts)
                )) * 1000000)::bigint AS occupied_us
                FROM segments s
                CROSS JOIN LATERAL generate_series(0, s.last - s.first) AS step
                CROSS JOIN LATERAL (SELECT s.first + step AS day) d
                CROSS JOIN LATERAL (SELECT public.analytics_day_start(tz, d.day) AS starts,
                    public.analytics_day_start(tz, d.day + 1) AS ends) b
                WHERE b.starts < b.ends AND s.starts < b.ends AND b.starts < s.ends
                  AND (first_day IS NULL OR d.day BETWEEN first_day AND last_day)
                GROUP BY lot_id, d.day
            )
            SELECT target_tenant, lot_id, day, COALESCE(s.revenue_minor, 0),
                   COALESCE(s.rentals_count, 0), COALESCE(s.cancelled_count, 0),
                   COALESCE(s.overdue_count, 0), COALESCE(u.occupied_us, 0)
            FROM starts s FULL JOIN usage u USING (lot_id, day)
            WHERE first_day IS NULL OR day BETWEEN first_day AND last_day;

            DELETE FROM public.analytics_rental_month a WHERE a.tenant_id = target_tenant
                AND (target_lots IS NULL OR a.lot_id = ANY(target_lots))
                AND (first_month IS NULL OR a.day >= first_month AND a.day < next_month);
            INSERT INTO public.analytics_rental_month
                (tenant_id, lot_id, day, revenue_minor, rentals_count, cancelled_count,
                 overdue_count, occupied_us)
            SELECT target_tenant, a.lot_id, date_trunc('month', a.day::timestamp)::date,
                   SUM(a.revenue_minor), SUM(a.rentals_count), SUM(a.cancelled_count),
                   SUM(a.overdue_count), SUM(a.occupied_us)
            FROM public.analytics_rental_day a
            WHERE a.tenant_id = target_tenant
              AND (target_lots IS NULL OR a.lot_id = ANY(target_lots))
              AND (first_month IS NULL OR a.day >= first_month AND a.day < next_month)
            GROUP BY a.lot_id, 3;

            INSERT INTO public.analytics_fleet_day AS f
                (tenant_id, day, revenue_minor, rentals_count, cancelled_count, occupied_us)
            SELECT target_tenant, a.day, SUM(a.revenue_minor), SUM(a.rentals_count),
                   SUM(a.cancelled_count), SUM(a.occupied_us)
            FROM public.analytics_rental_day a
            WHERE a.tenant_id = target_tenant
              AND (target_lots IS NULL OR a.lot_id = ANY(target_lots))
              AND (first_day IS NULL OR a.day BETWEEN first_day AND last_day)
            GROUP BY a.day
            ON CONFLICT (tenant_id, day) DO UPDATE SET
                revenue_minor = f.revenue_minor + EXCLUDED.revenue_minor,
                rentals_count = f.rentals_count + EXCLUDED.rentals_count,
                cancelled_count = f.cancelled_count + EXCLUDED.cancelled_count,
                occupied_us = f.occupied_us + EXCLUDED.occupied_us;
            DELETE FROM public.analytics_fleet_day f WHERE f.tenant_id = target_tenant
                AND (first_day IS NULL OR f.day BETWEEN first_day AND last_day)
                AND f.rentals_count = 0 AND f.occupied_us = 0;
        END
        $$
    """)

    _install_triggers()

    # The writer locks protect the backfill until trigger installation commits.
    op.execute("""
        DO $$
        DECLARE
            target uuid;
            original_tenant text := current_setting('app.tenant_id', true);
        BEGIN
            FOR target IN SELECT id FROM public.tenant LOOP
                PERFORM set_config('app.tenant_id', target::text, true);
                PERFORM public.analytics_refresh_days(target, NULL, NULL, NULL);
            END LOOP;
            PERFORM set_config('app.tenant_id', COALESCE(original_tenant, ''), true);
        END
        $$
    """)


def _install_triggers() -> None:
    fields = "tenant_id, lot_id, start_time, end_time, status, price_minor, id"
    for event, aliases, changes in (
        ("insert", "NEW TABLE AS new_rentals", "SELECT * FROM new_rentals"),
        ("delete", "OLD TABLE AS old_rentals", "SELECT * FROM old_rentals"),
        (
            "update",
            "OLD TABLE AS old_rentals NEW TABLE AS new_rentals",
            f"(SELECT {fields} FROM old_rentals EXCEPT SELECT {fields} FROM new_rentals) "
            "UNION ALL "
            f"(SELECT {fields} FROM new_rentals EXCEPT SELECT {fields} FROM old_rentals)",
        ),
    ):
        op.execute(f"""
            CREATE FUNCTION public.analytics_rental_{event}()
            RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
            AS $$
            DECLARE
                scope record;
                original_tenant text := current_setting('app.tenant_id', true);
            BEGIN
                FOR scope IN
                    SELECT tenant_id, ARRAY_AGG(DISTINCT lot_id) AS lots,
                           MIN(start_time) AS starts, MAX(
                        CASE WHEN status IN ('active', 'overdue', 'completed') THEN end_time
                             ELSE start_time END
                    ) AS ends
                    FROM ({changes}) changed
                    GROUP BY tenant_id ORDER BY tenant_id
                LOOP
                    PERFORM set_config('app.tenant_id', scope.tenant_id::text, true);
                    IF EXISTS (SELECT FROM public.tenant WHERE id = scope.tenant_id) THEN
                        PERFORM public.analytics_lock_refresh(scope.tenant_id);
                        PERFORM public.analytics_refresh_days(
                            scope.tenant_id, scope.lots, scope.starts, scope.ends
                        );
                    END IF;
                END LOOP;
                PERFORM set_config('app.tenant_id', COALESCE(original_tenant, ''), true);
                RETURN NULL;
            END
            $$
        """)
        op.execute(f"""
            CREATE TRIGGER analytics_rental_{event} AFTER {event} ON rental
            REFERENCING {aliases} FOR EACH STATEMENT
            EXECUTE FUNCTION public.analytics_rental_{event}()
        """)

    op.execute("""
        CREATE FUNCTION public.analytics_tenant_timezone()
        RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
        AS $$
        DECLARE original_tenant text := current_setting('app.tenant_id', true);
        BEGIN
            PERFORM set_config('app.tenant_id', NEW.id::text, true);
            PERFORM public.analytics_lock_refresh(NEW.id);
            PERFORM public.analytics_refresh_days(NEW.id, NULL, NULL, NULL);
            PERFORM set_config('app.tenant_id', COALESCE(original_tenant, ''), true);
            RETURN NULL;
        END
        $$
    """)
    op.execute("""
        CREATE TRIGGER analytics_tenant_timezone AFTER UPDATE OF timezone ON tenant
        FOR EACH ROW WHEN (OLD.timezone IS DISTINCT FROM NEW.timezone)
        EXECUTE FUNCTION public.analytics_tenant_timezone()
    """)
    for function in (
        "analytics_lock_refresh(uuid)",
        "analytics_refresh_days(uuid, uuid[], timestamptz, timestamptz)",
        "analytics_rental_insert()",
        "analytics_rental_update()",
        "analytics_rental_delete()",
        "analytics_tenant_timezone()",
    ):
        op.execute(f"REVOKE ALL ON FUNCTION public.{function} FROM PUBLIC")


def downgrade() -> None:
    op.execute("DROP TRIGGER analytics_tenant_timezone ON tenant")
    op.execute("DROP FUNCTION public.analytics_tenant_timezone()")
    for event in ("insert", "update", "delete"):
        op.execute(f"DROP TRIGGER analytics_rental_{event} ON rental")
        op.execute(f"DROP FUNCTION public.analytics_rental_{event}()")
    op.execute(
        "DROP FUNCTION public.analytics_refresh_days(uuid, uuid[], timestamptz, timestamptz)"
    )
    op.execute("DROP FUNCTION public.analytics_lock_refresh(uuid)")
    op.execute("DROP FUNCTION public.analytics_day_start(text, date)")
    op.drop_table("analytics_refresh_lock")
    op.drop_table("analytics_fleet_day")
    op.drop_table("analytics_rental_month")
    op.drop_table("analytics_rental_day")
    op.drop_index("ix_rental_analytics_fleet_usage", table_name="rental")
