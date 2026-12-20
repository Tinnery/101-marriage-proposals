"""Fixed aggregate-only PIT date reconciliation for annual report slots.

This module deliberately accepts no SQL, identifiers, predicates, or source
selection from callers. It returns period-level aggregates only; stock-level
rows and individual publication dates never leave PostgreSQL.
"""

from __future__ import annotations

from typing import Any


ANNUAL_REPORT_PIT_RECONCILIATION_SQL = """\
WITH report_slots AS (
    SELECT
        stock_code,
        report_year,
        period,
        report_year::text || 'q' || period::text AS normalized_period
    FROM annual_semi.reconciled_report
),
ju_candidates AS (
    SELECT
        stock_code,
        lower(btrim(period)) AS normalized_period,
        COUNT(*)::bigint AS candidate_count,
        COUNT(pub_date)::bigint AS dated_candidate_count,
        MIN(pub_date) AS min_pub_date
    FROM ju.pub_date
    WHERE lower(btrim(period)) ~ '^[0-9]{4}q[1-4]$'
    GROUP BY stock_code, lower(btrim(period))
),
cninfo_candidates AS (
    SELECT
        stock_code,
        lower(btrim(period)) AS normalized_period,
        COUNT(*)::bigint AS candidate_count,
        COUNT(pub_date)::bigint AS dated_candidate_count,
        MIN(pub_date) AS min_pub_date
    FROM cninfo.pub_date
    WHERE lower(btrim(period)) ~ '^[0-9]{4}q[1-4]$'
    GROUP BY stock_code, lower(btrim(period))
),
matched_slots AS (
    SELECT
        r.report_year,
        r.period,
        COALESCE(j.candidate_count, 0)::bigint AS ju_candidates,
        COALESCE(j.dated_candidate_count, 0)::bigint AS ju_dated_candidates,
        j.min_pub_date AS ju_pub_date,
        COALESCE(c.candidate_count, 0)::bigint AS cninfo_candidates,
        COALESCE(c.dated_candidate_count, 0)::bigint AS cninfo_dated_candidates,
        c.min_pub_date AS cninfo_pub_date
    FROM report_slots r
    LEFT JOIN ju_candidates j
      ON j.stock_code = r.stock_code
     AND j.normalized_period = r.normalized_period
    LEFT JOIN cninfo_candidates c
      ON c.stock_code = r.stock_code
     AND c.normalized_period = r.normalized_period
)
SELECT
    report_year,
    period,
    COUNT(*)::bigint AS reconciled_slots,
    COUNT(*) FILTER (WHERE ju_candidates > 0)::bigint AS ju_present_slots,
    COUNT(*) FILTER (WHERE ju_candidates = 1)::bigint AS ju_single_candidate_slots,
    COUNT(*) FILTER (WHERE ju_candidates > 1)::bigint AS ju_multi_candidate_slots,
    COALESCE(SUM(GREATEST(ju_candidates - 1, 0)), 0)::bigint
        AS ju_extra_candidate_rows,
    COUNT(*) FILTER (WHERE ju_candidates > 0 AND ju_dated_candidates = 0)::bigint
        AS ju_present_without_pub_date_slots,
    COUNT(*) FILTER (WHERE cninfo_candidates > 0)::bigint AS cninfo_present_slots,
    COUNT(*) FILTER (WHERE cninfo_candidates = 1)::bigint AS cninfo_single_candidate_slots,
    COUNT(*) FILTER (WHERE cninfo_candidates > 1)::bigint AS cninfo_multi_candidate_slots,
    COALESCE(SUM(GREATEST(cninfo_candidates - 1, 0)), 0)::bigint
        AS cninfo_extra_candidate_rows,
    COUNT(*) FILTER (WHERE cninfo_candidates > 0 AND cninfo_dated_candidates = 0)::bigint
        AS cninfo_present_without_pub_date_slots,
    COUNT(*) FILTER (WHERE ju_candidates > 0 AND cninfo_candidates > 0)::bigint
        AS both_present_slots,
    COUNT(*) FILTER (WHERE ju_candidates = 0 AND cninfo_candidates = 0)::bigint
        AS both_missing_slots,
    COUNT(*) FILTER (WHERE ju_candidates > 0 AND cninfo_candidates = 0)::bigint
        AS ju_only_slots,
    COUNT(*) FILTER (WHERE ju_candidates = 0 AND cninfo_candidates > 0)::bigint
        AS cninfo_only_slots,
    COUNT(*) FILTER (WHERE ju_candidates > 1 OR cninfo_candidates > 1)::bigint
        AS any_multi_candidate_slots,
    COUNT(*) FILTER (
        WHERE ju_candidates = 1 AND cninfo_candidates = 1
          AND ju_dated_candidates = 1 AND cninfo_dated_candidates = 1
    )::bigint AS both_unique_dates_comparable,
    COUNT(*) FILTER (
        WHERE ju_candidates = 1 AND cninfo_candidates = 1
          AND ju_dated_candidates = 1 AND cninfo_dated_candidates = 1
          AND ju_pub_date = cninfo_pub_date
    )::bigint AS both_unique_dates_equal,
    COUNT(*) FILTER (
        WHERE ju_candidates = 1 AND cninfo_candidates = 1
          AND ju_dated_candidates = 1 AND cninfo_dated_candidates = 1
          AND ju_pub_date <> cninfo_pub_date
    )::bigint AS both_unique_dates_conflict,
    COUNT(*) FILTER (
        WHERE ju_candidates = 1 AND cninfo_candidates = 1
          AND (ju_dated_candidates <> 1 OR cninfo_dated_candidates <> 1)
    )::bigint AS both_unique_but_date_unavailable,
    (SELECT COUNT(*)::bigint FROM ju.pub_date
      WHERE lower(btrim(period)) !~ '^[0-9]{4}q[1-4]$')
        AS ju_invalid_period_rows,
    (SELECT COUNT(*)::bigint FROM cninfo.pub_date
      WHERE lower(btrim(period)) !~ '^[0-9]{4}q[1-4]$')
        AS cninfo_invalid_period_rows
FROM matched_slots
GROUP BY report_year, period
ORDER BY report_year, period
"""


def run_annual_report_pit_reconciliation(conn) -> list[dict[str, Any]]:
    """Execute the fixed report-slot aggregate query inside a caller-owned transaction."""
    return conn.execute(ANNUAL_REPORT_PIT_RECONCILIATION_SQL).fetchall()
