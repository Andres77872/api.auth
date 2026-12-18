"""
API Audit Analytics Database Functions

Provides database functions for querying and analyzing API audit logs.
Wraps stored procedures from 07_sessions_analytics.sql with handle_db_operation error wrapping.
"""

import logging
from datetime import datetime, timezone
from typing import Optional, Dict, Any, Iterable, List, Tuple

from src.Util.admin_scope import call_audit_reader
from src.Util.audit_paths import audit_path_digest
from src.Util.audit_session_id import audit_session_id
from src.Util.db_config import get_connection
from src.Util.db_error_wrapper import handle_db_operation

# Configure logging
logger = logging.getLogger(__name__)


# =================== AUDIT LOGS ===================

def get_audit_logs(
    limit: int = 50,
    offset: int = 0,
    user_id: Optional[str] = None,
    project_id: Optional[str] = None,
    endpoint_path: Optional[str] = None,
    http_method: Optional[str] = None,
    status_code: Optional[int] = None,
    is_success: Optional[bool] = None,
    security_event: Optional[bool] = None,
    days: int = 30,
    *, allowed_projects: Optional[frozenset[str]] = None,
) -> List[Dict[str, Any]]:
    """
    Get paginated, filtered API audit logs.

    Args:
        limit: Maximum number of results (default 50)
        offset: Number of results to skip (default 0)
        user_id: Filter by user ID
        project_id: Filter by project ID
        endpoint_path: Filter by route pattern (partial match) or concrete path (exact)
        http_method: Filter by HTTP method
        status_code: Filter by response status code
        is_success: Filter by success/failure
        security_event: Filter by security event flag
        days: Number of days to look back (default 30)

    Returns:
        List of audit log dictionaries with enriched fields
    """
    def _get():
        with get_connection() as con:
            cur = con.cursor()
            call_audit_reader(cur, 'sp_get_audit_logs', [
                limit,
                offset,
                user_id,
                project_id,
                endpoint_path,
                http_method,
                status_code,
                is_success,
                security_event,
                days,
                audit_path_digest(endpoint_path),
            ], allowed_projects)

            columns = [
                'id', 'request_id', 'http_method', 'endpoint_path', 'route_pattern',
                'user_id', 'user_type', 'session_id',
                'request_body', 'request_query', 'request_size_bytes',
                'response_status', 'response_body', 'response_size_bytes',
                'request_timestamp', 'response_timestamp', 'duration_ms',
                'client_ip', 'user_agent', 'referer',
                'is_success', 'error_code', 'error_message',
                'project_id', 'target_resource_type', 'target_resource_id',
                'metadata', 'tags', 'security_event',
                'username', 'user_hash',
                'project_name', 'project_hash',
            ]

            results = cur.fetchall()
            logs = []
            for row in results:
                log = {}
                for i, col in enumerate(columns):
                    log[col] = row[i] if i < len(row) else None
                # Rows written before the fix hold a 256-char access-token prefix;
                # mask it so the list endpoint and exports never return token bytes.
                log['session_id'] = audit_session_id(log['session_id'])
                logs.append(log)

            return logs

    return handle_db_operation(
        _get,
        error_context=f"get_audit_logs(limit={limit}, offset={offset}, days={days})",
    )


def count_audit_logs(
    user_id: Optional[str] = None,
    project_id: Optional[str] = None,
    endpoint_path: Optional[str] = None,
    http_method: Optional[str] = None,
    status_code: Optional[int] = None,
    is_success: Optional[bool] = None,
    security_event: Optional[bool] = None,
    days: int = 30,
    *, allowed_projects: Optional[frozenset[str]] = None,
) -> int:
    """
    Count API audit logs matching filters.

    Returns:
        Integer count of matching logs
    """
    def _count():
        with get_connection() as con:
            cur = con.cursor()
            call_audit_reader(cur, 'sp_count_audit_logs', [
                user_id,
                project_id,
                endpoint_path,
                http_method,
                status_code,
                is_success,
                security_event,
                days,
                audit_path_digest(endpoint_path),
            ], allowed_projects)

            row = cur.fetchone()
            return row[0] if row else 0

    return handle_db_operation(
        _count,
        error_context=f"count_audit_logs(days={days})",
    )


# =================== AUDIT STATISTICS ===================

def get_audit_statistics(days: int = 7, *, allowed_projects: Optional[frozenset[str]] = None) -> Dict[str, Any]:
    """
    Get comprehensive audit statistics.

    Calls sp_get_audit_statistics which returns 4 result sets:
    1. Overview (total requests, success/failure rates, duration stats)
    2. By method (grouped by HTTP method)
    3. Top endpoints (most-hit endpoints, up to 20)
    4. Status distribution (grouped by status code)

    Returns:
        Dict with keys: overview, by_method, top_endpoints, status_distribution
    """
    def _get():
        with get_connection() as con:
            cur = con.cursor()
            call_audit_reader(cur, 'sp_get_audit_statistics', [days], allowed_projects)

            # Result set 1: Overview
            overview_row = cur.fetchone()
            overview = {}
            if overview_row:
                overview = {
                    'total_requests': overview_row[0] or 0,
                    'successful_requests': overview_row[1] or 0,
                    'failed_requests': overview_row[2] or 0,
                    'success_rate': round((overview_row[1] or 0) / max(overview_row[0] or 1, 1) * 100, 2),
                    'avg_duration_ms': round(float(overview_row[3] or 0), 2),
                    'max_duration_ms': overview_row[4] or 0,
                    'avg_request_size': round(float(overview_row[5] or 0), 2),
                    'avg_response_size': round(float(overview_row[6] or 0), 2),
                }

            cur.nextset()

            # Result set 2: By method
            by_method_rows = cur.fetchall()
            by_method = []
            for row in by_method_rows:
                by_method.append({
                    'http_method': row[0],
                    'request_count': row[1],
                    'avg_duration_ms': round(float(row[2] or 0), 2),
                })

            cur.nextset()

            # Result set 3: Top endpoints
            top_endpoints_rows = cur.fetchall()
            top_endpoints = []
            for row in top_endpoints_rows:
                top_endpoints.append({
                    'endpoint_path': row[0],
                    'request_count': row[1],
                    'avg_duration_ms': round(float(row[2] or 0), 2),
                    'success_count': row[3] or 0,
                    'failure_count': row[4] or 0,
                })

            cur.nextset()

            # Result set 4: Status distribution
            status_dist_rows = cur.fetchall()
            status_distribution = []
            for row in status_dist_rows:
                status_distribution.append({
                    'response_status': row[0],
                    'count': row[1],
                })

            return {
                'overview': overview,
                'by_method': by_method,
                'top_endpoints': top_endpoints,
                'status_distribution': status_distribution,
            }

    return handle_db_operation(
        _get,
        error_context=f"get_audit_statistics(days={days})",
    )


# =================== SECURITY EVENTS ===================
# GET /admin/audit/security-events reads two sources. These queries mirror
# sp_get_security_events_scoped and sp_get_recent_security_events_scoped, adding the severity
# filter in SQL so it applies before LIMIT, and counting every matching event.

SECURITY_EVENT_SOURCES = ("api_audit", "activity_log")

# Severity of an API-audit security event, from its HTTP status: 403 critical, 401 and 5xx
# warning, anything else info.
AUDIT_SEVERITY_SQL = (
    "CASE WHEN a.response_status = 403 THEN 'critical'"
    " WHEN a.response_status = 401 OR a.response_status BETWEEN 500 AND 599 THEN 'warning'"
    " ELSE 'info' END"
)

_AUDIT_EVENT_COLUMNS = (
    "id", "request_id", "http_method", "endpoint_path", "user_id", "user_type", "client_ip",
    "response_status", "error_code", "error_message", "request_timestamp", "duration_ms",
    "tags", "metadata", "username", "user_hash", "severity",
)
_ACTIVITY_EVENT_COLUMNS = (
    "id", "user_id", "activity_type", "details", "ip_address", "severity_level", "created_at",
    "username", "activity_name", "activity_description",
)


def _security_event_predicate(
    source: str, *, window: int, severity: Optional[str], allowed_projects: Optional[Iterable[str]],
) -> Tuple[str, List[Any]]:
    """The WHERE clause selecting one source's security events, and its parameters.

    ``window`` is in days for ``api_audit`` and in hours for ``activity_log``.
    """
    if source == "api_audit":
        conditions = ["a.security_event = TRUE", "a.request_timestamp >= DATE_SUB(NOW(), INTERVAL %s DAY)"]
        project_column, severity_sql = "a.affected_project_id", AUDIT_SEVERITY_SQL
    else:
        conditions = ["al.severity_level IN ('warning', 'critical')",
                      "al.created_at >= DATE_SUB(NOW(), INTERVAL %s HOUR)"]
        project_column, severity_sql = "al.affected_project_id", "al.severity_level"
    params: List[Any] = [window]
    if allowed_projects is not None:
        ids = sorted(str(project_id) for project_id in allowed_projects)
        conditions.append(f"{project_column} IN ({','.join(['%s'] * len(ids))})")
        params.extend(ids)
    if severity is not None:
        conditions.append(f"{severity_sql} = %s")
        params.append(severity)
    return " AND ".join(conditions), params


def _no_projects(allowed_projects: Optional[Iterable[str]]) -> bool:
    """An admin who administers no project sees no events, so there is nothing to read."""
    return allowed_projects is not None and not list(allowed_projects)


def get_security_events(
    limit: int = 100,
    offset: int = 0,
    days: int = 30,
    *, allowed_projects: Optional[frozenset[str]] = None,
    severity: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """The newest API-audit security events (``security_event`` set), each with its ``severity``.

    ``severity`` keeps one severity before ``limit`` and ``offset`` apply.
    """
    if _no_projects(allowed_projects):
        return []
    predicate, params = _security_event_predicate(
        "api_audit", window=days, severity=severity, allowed_projects=allowed_projects,
    )

    def _get():
        with get_connection() as con:
            cur = con.cursor()
            cur.execute(
                "SELECT a.id, a.request_id, a.http_method, a.endpoint_path, a.user_id, a.user_type,"
                " a.client_ip, a.response_status, a.error_code, a.error_message, a.request_timestamp,"
                f" a.duration_ms, a.tags, a.metadata, u.username, u.user_hash, {AUDIT_SEVERITY_SQL}"
                " FROM api_audit_log a LEFT JOIN users u ON a.user_id = u.id"
                f" WHERE {predicate} ORDER BY a.request_timestamp DESC, a.id LIMIT %s OFFSET %s",
                [*params, limit, offset],
            )
            return [dict(zip(_AUDIT_EVENT_COLUMNS, row)) for row in cur.fetchall()]

    return handle_db_operation(
        _get,
        error_context=f"get_security_events(limit={limit}, offset={offset}, days={days})",
    )


def get_activity_security_events(
    p_hours: int = 24,
    p_limit: int = 100,
    *, allowed_projects: Optional[frozenset[str]] = None,
    severity: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """The newest activity-log events of severity ``warning`` or ``critical``.

    ``severity`` keeps one of them before ``p_limit`` applies.
    """
    if _no_projects(allowed_projects):
        return []
    predicate, params = _security_event_predicate(
        "activity_log", window=p_hours, severity=severity, allowed_projects=allowed_projects,
    )

    def _get():
        with get_connection() as con:
            cur = con.cursor()
            cur.execute(
                "SELECT al.id, al.user_id, al.activity_type, al.details, al.ip_address, al.severity_level,"
                " al.created_at, u.username, ac.activity_name, ac.activity_description"
                " FROM activity_logs al LEFT JOIN users u ON al.user_id = u.id"
                " LEFT JOIN activity_catalog ac ON al.activity_catalog_id = ac.id"
                f" WHERE {predicate} ORDER BY al.created_at DESC, al.id LIMIT %s",
                [*params, p_limit],
            )
            return [dict(zip(_ACTIVITY_EVENT_COLUMNS, row)) for row in cur.fetchall()]

    return handle_db_operation(
        _get,
        error_context=f"get_activity_security_events(hours={p_hours}, limit={p_limit})",
    )


def count_security_events(
    days: int,
    *, sources: Iterable[str] = SECURITY_EVENT_SOURCES,
    severity: Optional[str] = None,
    allowed_projects: Optional[frozenset[str]] = None,
) -> Dict[str, Dict[str, int]]:
    """Every matching security event of the last ``days`` days, counted by source and severity.

    Uses the predicates of ``get_security_events`` and ``get_activity_security_events`` without
    their limits. A source missing from ``sources`` counts as empty.
    """
    wanted = set(sources)
    counts: Dict[str, Dict[str, int]] = {source: {} for source in SECURITY_EVENT_SOURCES}
    queries = []
    for source in SECURITY_EVENT_SOURCES:
        if source not in wanted:
            continue
        window = days if source == "api_audit" else days * 24
        predicate, params = _security_event_predicate(
            source, window=window, severity=severity, allowed_projects=allowed_projects,
        )
        if source == "api_audit":
            sql = f"SELECT {AUDIT_SEVERITY_SQL} AS severity, COUNT(*) FROM api_audit_log a WHERE {predicate}"
        else:
            sql = f"SELECT al.severity_level AS severity, COUNT(*) FROM activity_logs al WHERE {predicate}"
        queries.append((source, f"{sql} GROUP BY severity", params))
    if _no_projects(allowed_projects) or not queries:
        return counts

    def _count():
        with get_connection() as con:
            cur = con.cursor()
            for source, sql, params in queries:
                cur.execute(sql, params)
                counts[source] = {str(severity): int(count) for severity, count in cur.fetchall()}
            return counts

    return handle_db_operation(_count, error_context=f"count_security_events(days={days})")


# =================== FAILED REQUESTS ===================


# =================== USER API ACTIVITY SUMMARY ===================

def get_user_api_activity_summary(
    user_id: str,
    days: int = 30,
    *, allowed_projects: Optional[frozenset[str]] = None,
) -> Dict[str, Any]:
    """
    Get user activity summary from api_audit_log.

    Calls sp_get_user_api_activity_summary which returns 2 result sets:
    1. Summary (total requests, success/failure, unique endpoints, time range)
    2. Endpoint activity breakdown (grouped by endpoint + method)

    Returns:
        Dict with keys: summary (single row dict), endpoint_activity (list of dicts)
    """
    def _get():
        with get_connection() as con:
            cur = con.cursor()
            call_audit_reader(cur, 'sp_get_user_api_activity_summary', [user_id, days], allowed_projects)

            # Result set 1: Summary
            summary_row = cur.fetchone()
            summary = {}
            if summary_row:
                summary = {
                    'total_requests': summary_row[0] or 0,
                    'successful_requests': summary_row[1] or 0,
                    'failed_requests': summary_row[2] or 0,
                    'unique_endpoints': summary_row[3] or 0,
                    'first_request': summary_row[4],
                    'last_request': summary_row[5],
                    'avg_duration_ms': round(float(summary_row[6] or 0), 2),
                }

            cur.nextset()

            # Result set 2: Endpoint activity
            endpoint_rows = cur.fetchall()
            endpoint_activity = []
            for row in endpoint_rows:
                endpoint_activity.append({
                    'endpoint_path': row[0],
                    'http_method': row[1],
                    'request_count': row[2],
                    'last_access': row[3],
                })

            return {
                'summary': summary,
                'endpoint_activity': endpoint_activity,
            }

    return handle_db_operation(
        _get,
        error_context=f"get_user_api_activity_summary(user_id={user_id}, days={days})",
    )
