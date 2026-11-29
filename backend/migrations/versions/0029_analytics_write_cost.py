"""Update booking counters directly when no other analytics measure changes."""

from alembic import op

revision = "0029_analytics_write_cost"
down_revision = "0028_analytics_aggregates"
branch_labels = None
depends_on = None

_REFRESH = """
    PERFORM public.analytics_refresh_days(scope.tenant_id, scope.lots, scope.starts, scope.ends);
"""

# Booking contributes one start count to its local day and month. It has no
# revenue, cancellations, overdue count or occupied time until a status changes.
_BOOKED_COUNTERS = """
    SELECT timezone INTO tz FROM public.tenant WHERE id = scope.tenant_id;
    INSERT INTO public.analytics_rental_day AS d
        (tenant_id, lot_id, day, revenue_minor, rentals_count, cancelled_count,
         overdue_count, occupied_us)
    SELECT scope.tenant_id, r.lot_id, timezone(tz, r.start_time)::date, 0, COUNT(*), 0, 0, 0
    FROM new_rentals r WHERE r.tenant_id = scope.tenant_id
    GROUP BY r.lot_id, 3
    ON CONFLICT (tenant_id, lot_id, day) DO UPDATE SET
        rentals_count = d.rentals_count + EXCLUDED.rentals_count;

    INSERT INTO public.analytics_rental_month AS m
        (tenant_id, lot_id, day, revenue_minor, rentals_count, cancelled_count,
         overdue_count, occupied_us)
    SELECT scope.tenant_id, r.lot_id, date_trunc('month', timezone(tz, r.start_time))::date,
           0, COUNT(*), 0, 0, 0
    FROM new_rentals r WHERE r.tenant_id = scope.tenant_id
    GROUP BY r.lot_id, 3
    ON CONFLICT (tenant_id, lot_id, day) DO UPDATE SET
        rentals_count = m.rentals_count + EXCLUDED.rentals_count;

    INSERT INTO public.analytics_fleet_day AS f
        (tenant_id, day, revenue_minor, rentals_count, cancelled_count, occupied_us)
    SELECT scope.tenant_id, timezone(tz, r.start_time)::date, 0, COUNT(*), 0, 0
    FROM new_rentals r WHERE r.tenant_id = scope.tenant_id
    GROUP BY 2
    ON CONFLICT (tenant_id, day) DO UPDATE SET
        rentals_count = f.rentals_count + EXCLUDED.rentals_count;
"""


def _replace_insert_trigger(*, fast_bookings: bool) -> None:
    recalculate = _REFRESH
    if fast_bookings:
        recalculate = f"""
            IF scope.only_booked THEN
                {_BOOKED_COUNTERS}
            ELSE
                {_REFRESH}
            END IF;
        """
    op.execute(f"""
        CREATE OR REPLACE FUNCTION public.analytics_rental_insert()
        RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
        AS $$
        DECLARE
            scope record;
            tz text;
            original_tenant text := current_setting('app.tenant_id', true);
        BEGIN
            FOR scope IN
                SELECT tenant_id, ARRAY_AGG(DISTINCT lot_id) AS lots,
                       MIN(start_time) AS starts, MAX(
                    CASE WHEN status IN ('active', 'overdue', 'completed') THEN end_time
                         ELSE start_time END
                ) AS ends, BOOL_AND(status = 'booked') AS only_booked
                FROM new_rentals
                GROUP BY tenant_id ORDER BY tenant_id
            LOOP
                PERFORM set_config('app.tenant_id', scope.tenant_id::text, true);
                IF EXISTS (SELECT FROM public.tenant WHERE id = scope.tenant_id) THEN
                    PERFORM public.analytics_lock_refresh(scope.tenant_id);
                    {recalculate}
                END IF;
            END LOOP;
            PERFORM set_config('app.tenant_id', COALESCE(original_tenant, ''), true);
            RETURN NULL;
        END
        $$
    """)


def upgrade() -> None:
    _replace_insert_trigger(fast_bookings=True)


def downgrade() -> None:
    _replace_insert_trigger(fast_bookings=False)
