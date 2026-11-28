from collections.abc import AsyncGenerator
from uuid import UUID

from anyio import CancelScope
from sqlalchemy import RowMapping, TextClause, text
from sqlalchemy.ext.asyncio import AsyncSession

from src.application.dtos.analytics_dto import (
    AnalyticsBucket,
    AnalyticsExportRow,
    AnalyticsGroupBy,
    AnalyticsLotRef,
    AnalyticsRental,
    AnalyticsSummary,
)
from src.application.dtos.verification_dto import AdminUserRef
from src.domain.value_objects.time_range import TimeRange

_REVENUE_STATUSES = "('active', 'overdue', 'completed')"
_RENTAL_RANGE = "tstzrange(r.start_time, r.end_time, '[)')"
_IN_PERIOD = "r.start_time >= :starts AND r.start_time < :ends"
_UTILIZATION = """
    COALESCE(
        ROUND(100 * occupied_seconds / NULLIF(available_seconds, 0), 1), 0
    ) AS utilization_pct
"""
_PERIOD_SECONDS = "EXTRACT(EPOCH FROM CAST(:ends AS timestamptz) - CAST(:starts AS timestamptz))"


def _scoped_lots(filter_lot: bool, filter_category: bool) -> str:
    lot_filter = "AND id = :lot_id" if filter_lot else ""
    category_filter = "AND category_id = :category_id" if filter_category else ""
    return f"""
    SELECT id, name, category_id, status
    FROM lot
    WHERE tenant_id = :tenant_id {lot_filter} {category_filter}
    """


def _day_metrics(filter_lot: bool, filter_category: bool, *, use_months: bool = False) -> str:
    lot_filter = "AND r.lot_id = :lot_id" if filter_lot else ""
    category_filter = "AND r.lot_id IN (SELECT id FROM scoped_lots)" if filter_category else ""
    monthly_span = (
        """
        month_span AS (
            SELECT CASE WHEN first_day = date_trunc('month', first_day::timestamp)::date
                        THEN first_day
                        ELSE (date_trunc('month', first_day::timestamp)
                              + interval '1 month')::date END AS first_month,
                   date_trunc('month', (last_day + 1)::timestamp)::date AS next_month
            FROM full_span
        ),
    """
        if use_months
        else ""
    )
    full_ranges = (
        """
        SELECT first_day AS lo, LEAST(last_day + 1, first_month) AS hi
        FROM full_span CROSS JOIN month_span
        UNION ALL
        SELECT GREATEST(first_day, next_month, first_month), last_day + 1
        FROM full_span CROSS JOIN month_span
    """
        if use_months
        else "SELECT first_day AS lo, last_day + 1 AS hi FROM full_span"
    )
    months = (
        f"""
        UNION ALL
        SELECT r.lot_id, r.day, r.revenue_minor, r.rentals_count, r.cancelled_count,
               r.overdue_count, r.occupied_us
        FROM analytics_rental_month r
        CROSS JOIN month_span m
        WHERE r.tenant_id = :tenant_id {lot_filter} {category_filter}
          AND r.day >= m.first_month AND r.day < m.next_month
    """
        if use_months
        else ""
    )
    # Daily fleet totals can aggregate the stored rows directly. Combine those
    # compact totals with the source-row edge results after applying lot status.
    fleet_daily = not (use_months or filter_lot or filter_category)
    daily_group = "" if use_months else "JOIN scoped_lots l ON l.id = r.lot_id"
    daily_fields = (
        "r.lot_id, r.day, r.revenue_minor, r.rentals_count, r.cancelled_count, "
        "r.overdue_count, r.occupied_us"
        if use_months
        else "r.day, SUM(r.revenue_minor) AS revenue_minor, "
        "SUM(r.rentals_count) AS rentals_count, SUM(r.cancelled_count) AS cancelled_count, "
        "SUM(r.occupied_us) FILTER (WHERE l.status != 'archived') AS occupied_us"
    )
    daily_finishing = "" if use_months else "GROUP BY r.day"
    full_source = f"""
        SELECT {daily_fields}
        FROM analytics_rental_day r
        {daily_group}
        CROSS JOIN complete_day_ranges span
        WHERE r.tenant_id = :tenant_id {lot_filter} {category_filter}
          AND r.day >= span.lo AND r.day < span.hi
        {daily_finishing}
        {months}
    """
    if fleet_daily:
        full_source = """
            archived_usage AS MATERIALIZED (
                SELECT r.day, SUM(r.occupied_us) AS occupied_us
                FROM scoped_lots l
                CROSS JOIN complete_day_ranges span
                CROSS JOIN LATERAL (
                    SELECT r.day, r.occupied_us
                    FROM analytics_rental_day r
                    WHERE r.tenant_id = :tenant_id AND r.lot_id = l.id
                      AND r.day >= span.lo AND r.day < span.hi
                    OFFSET 0
                ) r
                WHERE l.status = 'archived'
                GROUP BY r.day
            ),
            full_metrics AS (
                SELECT f.day, f.revenue_minor, f.rentals_count, f.cancelled_count,
                       f.occupied_us - COALESCE(a.occupied_us, 0) AS occupied_us
                FROM analytics_fleet_day f
                LEFT JOIN archived_usage a ON a.day = f.day
                CROSS JOIN complete_day_ranges span
                WHERE f.tenant_id = :tenant_id AND f.day >= span.lo AND f.day < span.hi
            )
        """
    else:
        full_source = f"full_metrics AS ({full_source})"
    # Split on the tenant's real local midnight boundaries. Union occupied
    # ranges per lot within the clipped days, so overlapping rentals count once.
    return f"""
        settings AS (
            SELECT timezone AS tz FROM tenant WHERE id = :tenant_id
        ),
        local_dates AS (
            SELECT s.tz, first_day + step AS day
            FROM (
                SELECT tz, LEAST(start_date, end_date) - 1 AS first_day,
                       GREATEST(start_date, end_date) + 1 AS last_day
                FROM (
                    SELECT tz, timezone(tz, CAST(:starts AS timestamptz))::date AS start_date,
                           timezone(tz, CAST(:ends AS timestamptz)
                               - interval '1 microsecond')::date AS end_date
                    FROM settings
                ) bounds
            ) s
            CROSS JOIN LATERAL generate_series(0, last_day - first_day) AS step
        ),
        calendar AS MATERIALIZED (
            SELECT day, tz, analytics_day_start(tz, day) AS midnight,
                   analytics_day_start(tz, day + 1) AS next_midnight
            FROM local_dates
        ),
        calendar_shape AS (
            SELECT COALESCE(BOOL_OR(
                midnight <> timezone(tz, day::timestamp)
                AND midnight < :ends AND :starts < timezone(tz, day::timestamp)
            ), false) AS repeated_midnight
            FROM calendar
        ),
        days AS MATERIALIZED (
            SELECT day, tz, GREATEST(:starts, midnight) AS starts,
                   LEAST(:ends, next_midnight) AS ends,
                   NOT repeated_midnight AND :starts <= midnight AND next_midnight <= :ends
                       AS complete
            FROM calendar CROSS JOIN calendar_shape
            WHERE GREATEST(:starts, midnight) < LEAST(:ends, next_midnight)
        ),
        full_span AS (
            SELECT MIN(day) AS first_day, MAX(day) AS last_day FROM days WHERE complete
        ),
        {monthly_span}
        complete_day_ranges AS ({full_ranges}),
        partial_days AS MATERIALIZED (
            SELECT day, starts, ends FROM days WHERE NOT complete
        ),
        partial_usage AS (
            SELECT d.day, r.lot_id,
                   range_agg(tstzrange(GREATEST(d.starts, r.start_time),
                                       LEAST(d.ends, r.end_time), '[)')) AS occupied
            FROM partial_days d
            CROSS JOIN LATERAL (
                SELECT r.lot_id, r.start_time, r.end_time
                FROM rental r
                WHERE r.tenant_id = :tenant_id {lot_filter} {category_filter}
                  AND r.status IN {_REVENUE_STATUSES}
                  AND {_RENTAL_RANGE} && tstzrange(d.starts, d.ends, '[)')
                  AND r.start_time < d.ends
                  AND r.end_time > d.starts
                OFFSET 0
            ) r
            GROUP BY d.day, r.lot_id
        ),
        partial_finance AS (
            SELECT r.day, r.lot_id,
                   COALESCE(SUM(r.price_minor) FILTER (
                       WHERE r.status IN {_REVENUE_STATUSES}
                   ), 0) AS revenue_minor,
                   COUNT(*) AS rentals_count,
                   COUNT(*) FILTER (WHERE r.status = 'cancelled') AS cancelled_count,
                   COUNT(*) FILTER (WHERE r.status = 'overdue') AS overdue_count
            FROM (
                SELECT d.day, r.lot_id, r.price_minor, r.status
                FROM partial_days d CROSS JOIN calendar_shape
                CROSS JOIN LATERAL (
                    SELECT r.lot_id, r.price_minor, r.status
                    FROM rental r
                    WHERE r.tenant_id = :tenant_id {lot_filter} {category_filter}
                      AND r.start_time >= d.starts AND r.start_time < d.ends
                    OFFSET 0
                ) r
                WHERE NOT repeated_midnight

                UNION ALL

                SELECT timezone(s.tz, r.start_time)::date AS day,
                       r.lot_id, r.price_minor, r.status
                FROM rental r
                CROSS JOIN settings s
                WHERE r.tenant_id = :tenant_id {lot_filter} {category_filter}
                  AND {_IN_PERIOD}
                  AND (SELECT repeated_midnight FROM calendar_shape)
            ) r
            GROUP BY r.day, r.lot_id
        ),
        {full_source},
        clipped_metrics AS (
            SELECT lot_id, day, COALESCE(f.revenue_minor, 0) AS revenue_minor,
                   COALESCE(f.rentals_count, 0) AS rentals_count,
                   COALESCE(f.cancelled_count, 0) AS cancelled_count,
                   COALESCE(f.overdue_count, 0) AS overdue_count,
                   COALESCE((
                       SELECT (EXTRACT(EPOCH FROM SUM(
                           upper(segment) - lower(segment)
                       )) * 1000000)::bigint
                       FROM unnest(u.occupied) AS segment
                   ), 0) AS occupied_us
            FROM partial_finance f FULL JOIN partial_usage u USING (day, lot_id)
        )
    """


def _totals_query(
    group_by: AnalyticsGroupBy | None, *, filter_lot: bool, filter_category: bool = False
) -> TextClause:
    if group_by == "lot":
        metrics = f"""
        SELECT id AS key, name AS label, revenue_minor, rentals_count, cancelled_count,
               overdue_count, occupied_seconds,
               CASE WHEN status != 'archived' THEN {_PERIOD_SECONDS} ELSE 0 END
                   AS available_seconds
        FROM lot_metrics
        """
    else:
        # Group over the catalog so an empty fleet/category still has a zero report.
        category = group_by == "category"
        key = "c.id AS key, c.name AS label," if category else ""
        category_filter = "AND c.id = :category_id " if filter_category else ""
        source = (
            "category c LEFT JOIN lot_metrics m ON m.category_id = c.id "
            f"WHERE c.tenant_id = :tenant_id {category_filter}GROUP BY c.id, c.name"
            if category
            else "lot_metrics m"
        )
        metrics = f"""
        SELECT {key}
            COALESCE(SUM(m.revenue_minor), 0) AS revenue_minor,
            COALESCE(SUM(m.rentals_count), 0) AS rentals_count,
            COALESCE(SUM(m.cancelled_count), 0) AS cancelled_count,
            COALESCE(SUM(m.overdue_count), 0) AS overdue_count,
            COALESCE(SUM(m.occupied_seconds), 0) AS occupied_seconds,
            COUNT(m.id) FILTER (WHERE m.status != 'archived') * {_PERIOD_SECONDS}
                AS available_seconds
        FROM {source}
        """
    ordering = "ORDER BY revenue_minor DESC, label, key" if group_by is not None else ""
    return text(f"""
        WITH scoped_lots AS ({_scoped_lots(filter_lot, filter_category)}),
        {_day_metrics(filter_lot, filter_category, use_months=True)},
        totals AS (
            SELECT lot_id, SUM(revenue_minor) AS revenue_minor, SUM(rentals_count) AS rentals_count,
                   SUM(cancelled_count) AS cancelled_count, SUM(overdue_count) AS overdue_count,
                   SUM(occupied_us) / 1000000 AS occupied_seconds
            FROM (TABLE full_metrics UNION ALL TABLE clipped_metrics) parts
            GROUP BY lot_id
        ),
        lot_metrics AS (
            SELECT l.id, l.name, l.category_id, l.status,
                   COALESCE(t.revenue_minor, 0) AS revenue_minor,
                   COALESCE(t.rentals_count, 0) AS rentals_count,
                   COALESCE(t.cancelled_count, 0) AS cancelled_count,
                   COALESCE(t.overdue_count, 0) AS overdue_count,
                   CASE WHEN l.status != 'archived' THEN COALESCE(t.occupied_seconds, 0)
                        ELSE 0 END AS occupied_seconds
            FROM scoped_lots l
            LEFT JOIN totals t ON t.lot_id = l.id
        ),
        metrics AS ({metrics})
        SELECT *, {_UTILIZATION}
        FROM metrics
        {ordering}
    """)


def _daily_query(*, filter_lot: bool, filter_category: bool = False) -> TextClause:
    return text(f"""
        WITH scoped_lots AS ({_scoped_lots(filter_lot, filter_category)}),
        {_day_metrics(filter_lot, filter_category)},
        fleet AS (
            SELECT COUNT(*) AS lots FROM scoped_lots WHERE status != 'archived'
        ),
        totals AS (
            SELECT day, revenue_minor, rentals_count, cancelled_count,
                   occupied_us / 1000000 AS occupied_seconds
            FROM full_metrics

            UNION ALL

            SELECT m.day, SUM(m.revenue_minor),
                   SUM(m.rentals_count) AS rentals_count, SUM(m.cancelled_count) AS cancelled_count,
                   SUM(m.occupied_us) FILTER (WHERE l.status != 'archived') / 1000000
            FROM clipped_metrics m JOIN scoped_lots l ON l.id = m.lot_id
            GROUP BY m.day
        ),
        report_days AS (
            SELECT day, EXTRACT(EPOCH FROM ends - starts) AS seconds FROM days
            UNION ALL
            SELECT day, 0 FROM totals t WHERE NOT EXISTS (SELECT FROM days d WHERE d.day = t.day)
        ),
        metrics AS (
            SELECT d.day AS key, d.day AS label,
                   COALESCE(t.revenue_minor, 0) AS revenue_minor,
                   COALESCE(t.rentals_count, 0) AS rentals_count,
                   COALESCE(t.cancelled_count, 0) AS cancelled_count,
                   COALESCE(t.occupied_seconds, 0) AS occupied_seconds,
                   fleet.lots * d.seconds AS available_seconds
            FROM report_days d
            CROSS JOIN fleet
            LEFT JOIN totals t ON t.day = d.day
        )
        SELECT *, {_UTILIZATION}
        FROM metrics
        ORDER BY key
    """)


def _bucket(row: RowMapping) -> AnalyticsBucket:
    return AnalyticsBucket(
        key=str(row.key),
        label=str(row.label),
        revenue_minor=int(row.revenue_minor),
        rentals_count=int(row.rentals_count),
        cancelled_count=int(row.cancelled_count),
        utilization_pct=float(row.utilization_pct),
    )


def _summary(row: RowMapping, period: TimeRange) -> AnalyticsSummary:
    revenue = int(row.revenue_minor)
    rentals = int(row.rentals_count)
    cancelled = int(row.cancelled_count)
    non_cancelled = rentals - cancelled
    # Keep the entire minor-unit calculation exact even above the float precision limit.
    average = (2 * revenue + non_cancelled) // (2 * non_cancelled) if non_cancelled else 0
    return AnalyticsSummary(
        period_from=period.start,
        period_to=period.end,
        revenue_minor=revenue,
        rentals_count=rentals,
        cancelled_count=cancelled,
        overdue_count=int(row.overdue_count),
        avg_rental_minor=average,
        utilization_pct=float(row.utilization_pct),
    )


class AnalyticsRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._tenant_id = UUID(str(session.info["tenant_id"]))

    def _params(
        self, period: TimeRange, lot_id: UUID | None = None, category_id: UUID | None = None
    ) -> dict[str, object]:
        params: dict[str, object] = {
            "tenant_id": self._tenant_id,
            "starts": period.start,
            "ends": period.end,
        }
        if lot_id is not None:
            params["lot_id"] = lot_id
        if category_id is not None:
            params["category_id"] = category_id
        return params

    async def summary(
        self, period: TimeRange, *, lot_id: UUID | None = None, category_id: UUID | None = None
    ) -> AnalyticsSummary:
        result = await self._session.execute(
            _totals_query(
                None, filter_lot=lot_id is not None, filter_category=category_id is not None
            ),
            self._params(period, lot_id, category_id),
        )
        return _summary(result.mappings().one(), period)

    async def compare(
        self, period: TimeRange, previous: TimeRange, *, category_id: UUID | None = None
    ) -> tuple[AnalyticsSummary, AnalyticsSummary]:
        if period == previous:
            summary = await self.summary(period, category_id=category_id)
            return summary, summary
        current_query = _totals_query(
            None, filter_lot=False, filter_category=category_id is not None
        )
        previous_query = current_query.text.replace(":starts", ":prev_start").replace(
            ":ends", ":prev_end"
        )
        # Evaluate both windows in one statement so they use the same rental/catalog snapshot.
        result = await self._session.execute(
            text(f"""
                SELECT 0 AS period_index, current_window.*
                FROM ({current_query.text}) current_window
                UNION ALL
                SELECT 1 AS period_index, prior_window.* FROM ({previous_query}) prior_window
                ORDER BY period_index
            """),
            {
                **self._params(period, category_id=category_id),
                "prev_start": previous.start,
                "prev_end": previous.end,
            },
        )
        current_row, previous_row = result.mappings().all()
        return _summary(current_row, period), _summary(previous_row, previous)

    async def buckets(
        self,
        period: TimeRange,
        group_by: AnalyticsGroupBy,
        *,
        lot_id: UUID | None = None,
        category_id: UUID | None = None,
    ) -> list[AnalyticsBucket]:
        query = (
            _daily_query(filter_lot=lot_id is not None, filter_category=category_id is not None)
            if group_by == "day"
            else _totals_query(
                group_by, filter_lot=lot_id is not None, filter_category=category_id is not None
            )
        )
        result = await self._session.execute(query, self._params(period, lot_id, category_id))
        return [_bucket(row) for row in result.mappings()]

    async def lot(self, lot_id: UUID) -> AnalyticsLotRef | None:
        result = await self._session.execute(
            text("SELECT id, name FROM lot WHERE tenant_id = :tenant_id AND id = :lot_id"),
            {"tenant_id": self._tenant_id, "lot_id": lot_id},
        )
        row = result.mappings().one_or_none()
        return AnalyticsLotRef(id=row.id, name=row.name) if row is not None else None

    async def rentals(
        self, period: TimeRange, lot_id: UUID, *, limit: int, offset: int
    ) -> list[AnalyticsRental]:
        result = await self._session.execute(
            text(f"""
                SELECT r.id, r.start_time, r.end_time, r.status, r.price_minor, r.currency,
                       u.id AS user_id, u.name AS user_name, u.email AS user_email
                FROM rental r
                JOIN "user" u ON u.tenant_id = r.tenant_id AND u.id = r.user_id
                WHERE r.tenant_id = :tenant_id AND r.lot_id = :lot_id AND {_IN_PERIOD}
                ORDER BY r.start_time DESC, r.id DESC
                LIMIT :limit OFFSET :offset
            """),
            {**self._params(period, lot_id), "limit": limit, "offset": offset},
        )
        return [
            AnalyticsRental(
                id=row.id,
                start_time=row.start_time,
                end_time=row.end_time,
                status=row.status,
                price_minor=int(row.price_minor),
                currency=row.currency,
                user=AdminUserRef(id=row.user_id, name=row.user_name, email=row.user_email),
            )
            for row in result.mappings()
        ]

    async def iter_export(self, period: TimeRange) -> AsyncGenerator[AnalyticsExportRow]:
        result = await self._session.stream(
            text(f"""
                SELECT r.id, l.name AS lot_name, c.name AS category_name,
                       r.start_time, r.end_time, r.status, r.price_minor, r.currency
                FROM rental r
                JOIN lot l ON l.tenant_id = r.tenant_id AND l.id = r.lot_id
                JOIN category c ON c.tenant_id = l.tenant_id AND c.id = l.category_id
                WHERE r.tenant_id = :tenant_id AND {_IN_PERIOD}
                ORDER BY r.start_time, r.id
            """),
            self._params(period),
            execution_options={"yield_per": 1000},
        )
        try:
            async for row in result.mappings():
                yield AnalyticsExportRow(
                    id=row.id,
                    lot_name=row.lot_name,
                    category_name=row.category_name,
                    start_time=row.start_time,
                    end_time=row.end_time,
                    status=row.status,
                    price_minor=int(row.price_minor),
                    currency=row.currency,
                )
        finally:
            with CancelScope(shield=True):
                await result.close()
