"""
Audit Log Monitor API Routes

Provides HTTP API surface for the Magic Auth Dashboard's audit-log monitor feature,
exposing both logging systems (activity_logs and api_audit_log) as queryable,
filterable, and exportable endpoints.

Audit reads use current admin assignments. Global email delivery logs require root.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Annotated, Optional, Dict, Any, List

from fastapi import APIRouter, Depends, Path, Query, Request
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials

from src.Util.security import HTTPBearerOrCookie
from src.Util.admin_scope import audit_project_ids, require_root_authority
from src.Util.decorators import log_and_handle_errors
from src.Util.log_context_models import LogContext
from src.Util.error_handler import ErrorCode, NotFoundError, ValidationError
from src.Util.db import db_email, get_user_by_id
from src.Util.db.db_audit_analytics import (
    SECURITY_EVENT_SOURCES,
    count_security_events,
    get_activity_security_events,
    get_audit_logs,
    count_audit_logs,
    get_audit_statistics,
    get_security_events,
    get_user_api_activity_summary,
)
from src.Util.activity_logger import get_recent_activity
from src.Util.audit_export import (
    EXPORT_HARD_LIMIT,
    validate_export_request,
    stream_csv_export,
    stream_json_export,
    _check_export_count,
)

logger = logging.getLogger(__name__)

# Create router with /admin prefix (coexists with admin_dashboard.py)
router = APIRouter(prefix="/admin", tags=["Audit Logs"])
security = HTTPBearerOrCookie()


# =================== HELPER: Admin Auth Check ===================

def _derive_severity_from_status(status_code: Optional[int]) -> str:
    """
    Derive security event severity from HTTP status code.

    Mapping:
        401 -> warning
        403 -> critical
        5xx -> warning
        4xx (other) -> info
        2xx/3xx -> info
    """
    if status_code is None:
        return "info"
    if status_code == 401:
        return "warning"
    if status_code == 403:
        return "critical"
    if 500 <= status_code < 600:
        return "warning"
    return "info"


def _derive_event_type_from_audit_log(audit_entry: Dict[str, Any]) -> str:
    """Derive event_type from api_audit_log tags or error_code."""
    error_code = audit_entry.get("error_code")
    if error_code:
        return str(error_code)

    tags = audit_entry.get("tags")
    if tags:
        if isinstance(tags, str):
            try:
                tags = json.loads(tags)
            except (json.JSONDecodeError, TypeError):
                pass
        if isinstance(tags, list) and tags:
            # Return the most relevant tag (prefer security-related)
            for tag in tags:
                tag_str = str(tag).lower()
                if "security" in tag_str or "auth" in tag_str or "unauthorized" in tag_str:
                    return str(tag)
            return str(tags[0])

    return "api_event"


# =================== GET /admin/email/logs ===================

@router.get("/email/logs")
@log_and_handle_errors(
    operation_name="get_admin_email_logs",
    activity_type=None,
    log_success=False,
)
async def list_admin_email_logs(
    limit: int = Query(50, ge=1, le=500, description="Number of email delivery logs to return"),
    offset: int = Query(0, ge=0, description="Number of logs to skip"),
    status: Optional[str] = Query(
        None,
        description=(
            "Exact outbox status: pending, processing, retry, sent, delivered, bounced, "
            "complained, suppressed, dead or cancelled."
        ),
    ),
    purpose: Optional[str] = Query(
        None,
        description=(
            "Exact purpose: email_activation, password_reset, admin_password_reset, "
            "security_notification, delivery_operation or patreon_link_proof."
        ),
    ),
    provider: Optional[str] = Query(None, description="Exact provider name, e.g. `resend` or `mailpit`."),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """List transactional email outbox messages, newest first, with redacted recipients.

    **Auth:** Requires a root access token in the Bearer header or the `access_token` cookie. Other callers receive `403`.

    **Responses:** 200 with `logs` and offset `pagination`. Rows are newest first, ties broken
    by message id. There is no total count: `has_more` is true whenever a full page came back.
    A database failure answers `500` rather than an empty page. Rows expose `recipient_hash` (hex)
    and `recipient_masked` only; plaintext recipients, bodies and template variables are
    never returned.
    """

    require_root_authority(log_context.user_id)
    logs = db_email.list_email_delivery_logs(
        limit=limit,
        offset=offset,
        status=status,
        purpose=purpose,
        provider=provider,
    )
    return {
        "success": True,
        "logs": logs,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "returned": len(logs),
            "has_more": len(logs) == limit,
            "next_offset": offset + limit if len(logs) == limit else None,
        },
        "filters": {
            "status": status,
            "purpose": purpose,
            "provider": provider,
        },
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


# =================== GET /admin/audit/logs ===================

@router.get("/audit/logs")
@log_and_handle_errors(
    operation_name="get_audit_logs",
    activity_type=None,  # Read-only, no activity logging needed
    log_success=False,
)
async def list_audit_logs(
    limit: int = Query(50, ge=1, le=1000, description="Number of logs to return"),
    offset: int = Query(0, ge=0, description="Number of logs to skip"),
    user_id: Optional[str] = Query(None, description="Filter by internal user ID (`usr-...`), not user hash"),
    project_id: Optional[str] = Query(None, description="Filter by internal project ID (`proj-...`)"),
    endpoint_path: Optional[str] = Query(None, description="Filter by endpoint path (partial match)"),
    http_method: Optional[str] = Query(None, description="Filter by HTTP method, e.g. `GET`"),
    status_code: Optional[int] = Query(None, description="Filter by response status code"),
    is_success: Optional[bool] = Query(None, description="Filter by success/failure"),
    security_event: Optional[bool] = Query(None, description="Filter by security event flag"),
    days: int = Query(30, ge=1, le=365, description="Days to look back"),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """
    List per-request API audit records (written by the API audit middleware), newest first.

    **Auth:** Root can read all records. Admins can read records with a verified affected project they currently administer. Supply an access token in the Bearer header or the `access_token` cookie.

    **Responses:** 200 with `logs`, `pagination` (`total`, `has_more`, `next_offset`) and
    the echoed `filters`. Out-of-range `limit` or `days` is rejected with 400.
    """
    allowed_projects = audit_project_ids(log_context.user_id)

    # Validate limit range
    if limit < 1 or limit > 1000:
        raise ValidationError(
            message="Limit must be between 1 and 1000",
            error_code=ErrorCode.INVALID_RANGE,
        )

    logs = get_audit_logs(
        allowed_projects=allowed_projects,
        limit=limit,
        offset=offset,
        user_id=user_id,
        project_id=project_id,
        endpoint_path=endpoint_path,
        http_method=http_method,
        status_code=status_code,
        is_success=is_success,
        security_event=security_event,
        days=days,
    )

    total_count = count_audit_logs(
        allowed_projects=allowed_projects,
        user_id=user_id,
        project_id=project_id,
        endpoint_path=endpoint_path,
        http_method=http_method,
        status_code=status_code,
        is_success=is_success,
        security_event=security_event,
        days=days,
    )

    has_more = (offset + limit) < total_count
    next_offset = offset + limit if has_more else None

    return {
        "logs": logs,
        "pagination": {
            "total": total_count,
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": next_offset,
        },
        "filters": {
            "user_id": user_id,
            "project_id": project_id,
            "endpoint_path": endpoint_path,
            "http_method": http_method,
            "status_code": status_code,
            "is_success": is_success,
            "security_event": security_event,
            "days": days,
        },
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


# =================== GET /admin/audit/security-events ===================

@router.get("/audit/security-events")
@log_and_handle_errors(
    operation_name="get_security_events",
    activity_type=None,
    log_success=False,
)
async def list_security_events(
    limit: int = Query(100, ge=1, le=500, description="Maximum events to return"),
    days: int = Query(30, ge=1, le=365, description="Days to look back"),
    severity: Optional[str] = Query(None, description="Keep only this severity: `critical`, `warning` or `info`"),
    source: Optional[str] = Query(
        None,
        description="`api_audit` or `activity_log` to read one source only; omit for both (any other value returns no events)",
    ),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """
    List recent security events from the API audit log and the activity log, merged into one shape.

    **Auth:** Root can read all records. Admins can read records with a verified affected project they currently administer. Supply an access token in the Bearer header or the `access_token` cookie.

    **Behavior:** `severity` and `source` filter each source in the database, then the newest
    `limit` events of each are merged newest first and cut to `limit`. API-audit severity is
    derived from the HTTP status (403 = `critical`; 401 and 5xx = `warning`; otherwise `info`);
    activity-log events keep their stored severity (`warning` or `critical`). Each event
    carries `source`.

    **Responses:** 200 with `events` and a `summary`. `summary.total`, `by_source` and
    `by_severity` count every matching event in the period, not only the returned ones, so
    `summary.total` above `len(events)` means older events were left out. `period_hours`
    is `days × 24`.
    """
    allowed_projects = audit_project_ids(log_context.user_id)
    severity = severity or None  # an empty value filters nothing
    sources = [name for name in SECURITY_EVENT_SOURCES if source is None or source == name]

    events: List[Dict[str, Any]] = []

    # Fetch from api_audit_log (unless source filter excludes it)
    if "api_audit" in sources:
        api_events = get_security_events(
            allowed_projects=allowed_projects,
            limit=limit,
            offset=0,
            days=days,
            severity=severity,
        )
        for entry in api_events:
            sev = _derive_severity_from_status(entry.get("response_status"))
            events.append({
                "id": entry.get("id"),
                "source": "api_audit",
                "timestamp": entry.get("request_timestamp"),
                "severity": sev,
                "event_type": _derive_event_type_from_audit_log(entry),
                "user_id": entry.get("user_id"),
                "username": entry.get("username"),
                "client_ip": entry.get("client_ip"),
                "endpoint_path": entry.get("endpoint_path"),
                "http_method": entry.get("http_method"),
                "response_status": entry.get("response_status"),
                "error_code": entry.get("error_code"),
                "error_message": entry.get("error_message"),
                "duration_ms": entry.get("duration_ms"),
            })

    # Fetch from activity_logs (unless source filter excludes it)
    if "activity_log" in sources:
        hours = days * 24
        activity_events = get_activity_security_events(
            p_hours=hours, p_limit=limit, allowed_projects=allowed_projects, severity=severity,
        )
        for entry in activity_events:
            sev = entry.get("severity_level", "info")
            events.append({
                "id": entry.get("id"),
                "source": "activity_log",
                "timestamp": entry.get("created_at"),
                "severity": sev,
                "event_type": entry.get("activity_type"),
                "user_id": entry.get("user_id"),
                "username": entry.get("username"),
                "client_ip": entry.get("ip_address"),
                "details": entry.get("details"),
                "activity_name": entry.get("activity_name"),
            })

    # Sort by timestamp descending
    def _sort_key(e: Dict[str, Any]) -> Any:
        ts = e.get("timestamp")
        if ts is None:
            return datetime.min.replace(tzinfo=timezone.utc)
        if isinstance(ts, datetime):
            return ts
        return ts  # string comparison fallback

    events.sort(key=_sort_key, reverse=True)

    # Apply limit to the final merged result (spec: limit is on total merged events)
    events = events[:limit]

    # The summary counts every matching event in the period, not only the returned ones.
    counts = count_security_events(
        days, sources=sources, severity=severity, allowed_projects=allowed_projects,
    )
    by_source = {name: sum(counts.get(name, {}).values()) for name in SECURITY_EVENT_SOURCES}
    by_severity: Dict[str, int] = {}
    for per_severity in counts.values():
        for sev, count in per_severity.items():
            by_severity[sev] = by_severity.get(sev, 0) + count
    total = sum(by_source.values())

    return {
        "events": events,
        "summary": {
            "total": total,
            "by_source": by_source,
            "by_severity": by_severity,
            "period_hours": days * 24,
        },
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


# =================== GET /admin/audit/statistics ===================

@router.get("/audit/statistics")
@log_and_handle_errors(
    operation_name="get_audit_statistics",
    activity_type=None,
    log_success=False,
)
async def get_statistics(
    days: int = Query(7, ge=1, le=365, description="Days to look back"),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """
    Summarize API audit traffic over the last `days` days.

    **Auth:** Root can read all records. Admins can read records with a verified affected project they currently administer. Supply an access token in the Bearer header or the `access_token` cookie.

    **Responses:** 200 with `overview` (request totals, success/failure counts and
    duration stats), `by_method`, `top_endpoints` (up to 20) and `status_distribution`.
    """
    allowed_projects = audit_project_ids(log_context.user_id)

    # Validate days range
    if days < 1 or days > 365:
        raise ValidationError(
            message="Days must be between 1 and 365",
            error_code=ErrorCode.INVALID_RANGE,
        )

    stats = get_audit_statistics(days=days, allowed_projects=allowed_projects)

    return {
        "overview": stats.get("overview", {}),
        "by_method": stats.get("by_method", []),
        "top_endpoints": stats.get("top_endpoints", []),
        "status_distribution": stats.get("status_distribution", []),
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


# =================== POST /admin/audit/export ===================

# The handler parses the JSON body itself, so the real body is documented here.
_EXPORT_REQUEST_BODY: Dict[str, Any] = {
    "required": True,
    "description": "Export selection, sent as a JSON object.",
    "content": {
        "application/json": {
            "schema": {
                "type": "object",
                "required": ["source", "format"],
                "properties": {
                    "source": {
                        "type": "string",
                        "enum": ["activity", "api_audit"],
                        "description": "`activity` = activity log; `api_audit` = per-request API audit log.",
                    },
                    "format": {"type": "string", "enum": ["csv", "json"]},
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": EXPORT_HARD_LIMIT,
                        "default": 1000,
                        "description": "Maximum rows to export.",
                    },
                    "filters": {
                        "type": "object",
                        "description": (
                            "Optional filters. Both sources: `user_id`, `project_id` (internal IDs) and `days` "
                            "(default 30). `activity` also accepts `activity_type`; `api_audit` also accepts "
                            "`endpoint_path` (partial match), `http_method`, `status_code`, `is_success` and "
                            "`security_event`. Unknown keys are ignored."
                        ),
                        "additionalProperties": True,
                    },
                },
            },
            "example": {"source": "api_audit", "format": "csv", "limit": 500, "filters": {"days": 7, "is_success": False}},
        }
    },
}


@router.post(
    "/audit/export",
    openapi_extra={"requestBody": _EXPORT_REQUEST_BODY},
    responses={
        200: {
            "description": "Streamed file attachment (`Content-Disposition: attachment`).",
            "content": {
                "text/csv": {"schema": {"type": "string"}},
                "application/json": {"schema": {"type": "array", "items": {"type": "object"}}},
            },
        },
    },
)
@log_and_handle_errors(
    operation_name="export_audit_logs",
    activity_type=None,
    log_success=False,
)
async def export_logs(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> StreamingResponse:
    """
    Download activity-log or API-audit records as a CSV or JSON file attachment.

    **Auth:** Root can read all records. Admins can read records with a verified affected project they currently administer. Supply an access token in the Bearer header or the `access_token` cookie.

    **Request:** JSON body `{"source", "format", "limit"?, "filters"?}`; see the request
    body schema. `limit` defaults to 1,000 and may not exceed 10,000.

    **Responses:** 200 streamed attachment `audit_export_<source>_<UTC timestamp>.<format>`:
    `text/csv` (header row plus one row per record; an empty result is a blank line) or
    `application/json` (a JSON array of records). 400 for a missing or invalid field, a
    non-positive or too-large `limit`, or when more than 10,000 records match `filters`
    (regardless of `limit`; narrow the filters, e.g. `days`).
    """
    allowed_projects = audit_project_ids(log_context.user_id)

    # Parse request body
    try:
        body = await request.json()
    except Exception:
        raise ValidationError(
            message="Invalid JSON body",
            error_code=ErrorCode.INVALID_INPUT,
        )

    source = body.get("source")
    fmt = body.get("format")
    limit = body.get("limit")
    filters = body.get("filters", {}) or {}

    # Validate required fields
    if not source:
        raise ValidationError(
            message="Missing required field: source",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
        )

    if not fmt:
        raise ValidationError(
            message="Missing required field: format",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
        )

    # Validate export parameters
    is_valid, error_msg, effective_limit = validate_export_request(source, fmt, limit)
    if not is_valid:
        if "source" in error_msg.lower() or "format" in error_msg.lower():
            raise ValidationError(
                message=error_msg,
                error_code=ErrorCode.INVALID_ENUM_VALUE,
            )
        raise ValidationError(
            message=error_msg,
            error_code=ErrorCode.INVALID_RANGE,
        )

    # Check if total count exceeds hard limit
    total_count = _check_export_count(source, filters, effective_limit, allowed_projects=allowed_projects)
    if total_count > EXPORT_HARD_LIMIT:
        raise ValidationError(
            message=f"Export would return {total_count} records, exceeding the hard limit of {EXPORT_HARD_LIMIT}",
            error_code=ErrorCode.INVALID_RANGE,
        )

    # Generate filename
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"audit_export_{source}_{timestamp}.{fmt}"

    # Stream the export
    if fmt == "csv":
        return StreamingResponse(
            stream_csv_export(source, filters, effective_limit, allowed_projects=allowed_projects),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )
    else:  # json
        return StreamingResponse(
            stream_json_export(source, filters, effective_limit, allowed_projects=allowed_projects),
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )


# =================== GET /admin/users/{user_id}/activity ===================

@router.get("/users/{user_id}/activity")
@log_and_handle_errors(
    operation_name="get_user_activity",
    activity_type=None,
    log_success=False,
)
async def get_user_activity(
    user_id: Annotated[str, Path(description="Internal user ID (`usr-...`), not the public user hash.")],
    days: int = Query(30, ge=1, le=365, description="Days to look back"),
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """
    Summarize one user's recent activity-log and API-audit history with a merged timeline.

    **Auth:** Root can read all records. Admins can read records with a verified affected project they currently administer. Supply an access token in the Bearer header or the `access_token` cookie.

    **Responses:** 200 with `summary` (activity counts grouped by category and name from the
    user's latest 500 activity-log rows, plus API-audit totals and per-endpoint activity)
    and `timeline` (up to 50 entries from each source, newest first). 404 if the user ID
    does not exist.
    """
    allowed_projects = audit_project_ids(log_context.user_id)

    # Check user exists
    if allowed_projects is None and not get_user_by_id(user_id):
        raise NotFoundError(
            message=f"User not found: {user_id}",
            error_code=ErrorCode.USER_NOT_FOUND,
        )

    # Fetch activity log summary (from 11_activity_logging.sql)
    activity_summary_data = get_recent_activity(
        allowed_projects=allowed_projects,
        limit=500,
        offset=0,
        user_id=user_id,
        days=days,
    )

    # Build activity summary by category
    activity_by_category: Dict[str, Dict[str, Any]] = {}
    for entry in activity_summary_data:
        cat = entry.get("activity_category", "unknown")
        name = entry.get("activity_name", "unknown")
        key = f"{cat}::{name}"
        if key not in activity_by_category:
            activity_by_category[key] = {
                "activity_category": cat,
                "activity_name": name,
                "count": 0,
                "last_activity": None,
            }
        activity_by_category[key]["count"] += 1
        ts = entry.get("created_at")
        if ts and (activity_by_category[key]["last_activity"] is None or ts > activity_by_category[key]["last_activity"]):
            activity_by_category[key]["last_activity"] = ts

    activity_summary_list = list(activity_by_category.values())
    activity_summary_list.sort(key=lambda x: x["count"], reverse=True)

    # Fetch API audit summary (from 07_sessions_analytics.sql, renamed SP)
    api_summary_data = get_user_api_activity_summary(user_id=user_id, days=days, allowed_projects=allowed_projects)
    api_summary = api_summary_data.get("summary", {})
    api_endpoint_activity = api_summary_data.get("endpoint_activity", [])

    # Fetch recent API audit log entries for the timeline (individual events, not aggregates)
    api_audit_timeline_entries = get_audit_logs(
        allowed_projects=allowed_projects,
        limit=50,
        offset=0,
        user_id=user_id,
        days=days,
    )

    # Build combined timeline
    if allowed_projects is not None and not activity_summary_data and not api_audit_timeline_entries:
        raise NotFoundError(message="No visible activity for this user", error_code=ErrorCode.USER_NOT_FOUND)

    timeline: List[Dict[str, Any]] = []

    # Add activity log entries to timeline
    for entry in activity_summary_data[:50]:  # Limit timeline entries
        ts = entry.get("created_at")
        timeline.append({
            "source": "activity_log",
            "id": entry.get("id"),
            "timestamp": ts,
            "activity_type": entry.get("activity_type"),
            "activity_name": entry.get("activity_name"),
            "details": entry.get("details"),
            "severity_level": entry.get("severity_level"),
            "project_id": entry.get("project_id"),
            "ip_address": entry.get("ip_address"),
        })

    # Add API audit entries to timeline — use individual log entries with spec-required fields
    for entry in api_audit_timeline_entries[:50]:
        ts = entry.get("request_timestamp")
        timeline.append({
            "source": "api_audit",
            "id": entry.get("id"),
            "timestamp": ts,
            "http_method": entry.get("http_method"),
            "endpoint_path": entry.get("endpoint_path"),
            "response_status": entry.get("response_status"),
            "is_success": entry.get("is_success"),
            "duration_ms": entry.get("duration_ms"),
            "client_ip": entry.get("client_ip"),
        })

    # Sort timeline by timestamp descending
    def _timeline_sort_key(e: Dict[str, Any]) -> Any:
        ts = e.get("timestamp")
        if ts is None:
            return datetime.min.replace(tzinfo=timezone.utc)
        if isinstance(ts, datetime):
            return ts
        return ts

    timeline.sort(key=_timeline_sort_key, reverse=True)

    total_activities = len(activity_summary_data) + api_summary.get("total_requests", 0)

    return {
        "user_id": user_id,
        "summary": {
            "total_activities": total_activities,
            "activity_log_count": len(activity_summary_data),
            "api_audit_count": api_summary.get("total_requests", 0),
            "activity_summary": activity_summary_list,
            "api_audit_summary": api_summary,
        },
        "timeline": timeline,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
