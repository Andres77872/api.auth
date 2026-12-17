"""Verify exact webhook bytes, then commit one durable reconciliation request.

Patreon does not supply a reliable ordering key. Only an authoritative provider
read may select a level. Webhook payloads never grant or revoke benefits.
"""

from __future__ import annotations

import inspect
import json
import logging
from typing import Any, Mapping
from uuid import uuid4

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from src.Util import auth_constants as constants
from src.Util.activity_logger import ActivityType
from src.Util.api_audit_logger import APIAuditLogger
from src.Util.db import db_patreon
from src.Util.email.route_support import client_ip, user_agent
from src.Util.error_handler import rate_limit_headers
from src.Util.patreon.config import PatreonConfigError, load_patreon_config
from src.Util.patreon.rate_limit import PatreonRateLimitExceeded, PatreonRateLimiter
from src.Util.patreon.security import (
    compute_patreon_delivery_hash,
    hash_patreon_identifier,
    raw_body_sha256,
    sanitize_patreon_log_value,
    verify_patreon_webhook_signature,
)


logger = logging.getLogger(__name__)

router = APIRouter(tags=["Patreon Webhooks"])

rate_limiter = None

_WEBHOOK_PATH = constants.PATREON_WEBHOOK_ROUTE
_WEBHOOK_METHOD = "POST"
_GENERIC_ACCEPTED_BODY = {"success": True, "status": "accepted"}
_GENERIC_REJECTED_MESSAGE = "Webhook rejected."
_GENERIC_UNAVAILABLE_MESSAGE = "Webhook unavailable."
_GENERIC_RETRY_MESSAGE = "Webhook processing failed."
_SAFE_METADATA_DETAIL_KEYS = frozenset(
    {
        "allowed_event",
        "classification_status",
        "duplicate",
        "event_type",
        "is_complete",
        "reason",
        "resync_enqueued",
        "retry_after_seconds",
        "status_code",
        "tier_map_miss",
        "unknown_tier",
    }
)
_SAFE_CLASSIFICATION_STATUSES = frozenset(constants.PATREON_SAFE_ENTITLEMENT_STATUSES)
_SAFE_EVENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:_-.")


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _string_field(value: Any, *names: str, default: str | None = None) -> str | None:
    for name in names:
        candidate = value.get(name, None) if isinstance(value, Mapping) else getattr(value, name, None)
        if candidate is None:
            continue
        text = str(candidate).strip()
        if text:
            return text
    return default


def _bool_field(value: Any, name: str, default: bool = False) -> bool:
    candidate = value.get(name, default) if isinstance(value, Mapping) else getattr(value, name, default)
    if isinstance(candidate, bool):
        return candidate
    if candidate is None:
        return default
    return str(candidate).strip().lower() in {"1", "true", "yes", "y", "on"}


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_event_type(value: Any) -> str:
    text = str(value or "").strip()[:80]
    if not text or any(char not in _SAFE_EVENT_CHARS for char in text):
        return "unknown"
    return text


def _safe_status_code(value: Any, default: int = 200) -> int:
    try:
        status_code = int(value)
    except (TypeError, ValueError):
        return default
    return status_code if 100 <= status_code <= 599 else default


def _safe_retry_after_seconds(value: Any) -> int | None:
    if value is None:
        return None
    retry_after = _safe_int(value, 0)
    return max(1, retry_after) if retry_after > 0 else None


def _webhook_json_response(
    *,
    status_code: int = 200,
    message: str | None = None,
    retry_after_seconds: int | None = None,
) -> JSONResponse:
    """Return a generic webhook response with no provider-derived fields."""

    safe_status = _safe_status_code(status_code)
    content = dict(_GENERIC_ACCEPTED_BODY) if safe_status < 400 else {
        "success": False,
        "message": message or _GENERIC_REJECTED_MESSAGE,
    }
    headers = None
    retry_after = _safe_retry_after_seconds(retry_after_seconds)
    if retry_after is not None:
        headers = rate_limit_headers(retry_after)
    return JSONResponse(status_code=safe_status, content=content, headers=headers)


def _current_rate_limiter() -> PatreonRateLimiter:
    return rate_limiter or PatreonRateLimiter()


def _webhook_feature_ready(config: Any) -> bool:
    return bool(_bool_field(config, "webhooks_enabled") and _string_field(config, "webhook_secret"))


def _configured_allowed_events(config: Any) -> frozenset[str]:
    configured = (
        getattr(config, "allowed_webhook_events", None)
        or getattr(config, "webhook_event_allowlist", None)
        or getattr(config, "webhook_event_allow_list", None)
        or constants.DEFAULT_PATREON_ALLOWED_WEBHOOK_EVENTS
    )
    if isinstance(configured, str):
        values = [item.strip() for item in configured.split(",")]
    elif isinstance(configured, (list, tuple, set, frozenset)):
        values = [str(item).strip() for item in configured]
    else:
        values = list(constants.DEFAULT_PATREON_ALLOWED_WEBHOOK_EVENTS)
    return frozenset(_safe_event_type(item) for item in values if _safe_event_type(item) != "unknown")


def _event_allowed(config: Any, event_type: str) -> bool:
    checker = getattr(config, "is_webhook_event_allowed", None)
    if callable(checker):
        try:
            return bool(checker(event_type))
        except Exception:
            return False
    return event_type in _configured_allowed_events(config)


def _parse_json_after_verification(raw_body: bytes) -> Mapping[str, Any] | None:
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError):
        return None
    return payload if isinstance(payload, Mapping) else None


def _payload_member(payload: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    if not isinstance(payload, Mapping):
        return None
    data = payload.get("data")
    if isinstance(data, Mapping) and _string_field(data, "type") == "member":
        return data
    if _string_field(payload, "type") == "member":
        return payload
    return None


def _relationships(member: Mapping[str, Any] | None) -> Mapping[str, Any]:
    if not isinstance(member, Mapping):
        return {}
    relationships = member.get("relationships")
    return relationships if isinstance(relationships, Mapping) else {}


def _relationship_id(member: Mapping[str, Any] | None, name: str) -> str | None:
    relationship = _relationships(member).get(name)
    if not isinstance(relationship, Mapping):
        return None
    data = relationship.get("data")
    if isinstance(data, Mapping):
        return _string_field(data, "id")
    return None


def _config_secret(config: Any, *names: str) -> str | None:
    for name in names:
        value = _string_field(config, name)
        if value:
            return value
    return None


def _hash_identifier_or_none(
    *,
    raw_id: str | None,
    kind: str,
    secret: str | bytes | None,
) -> bytes | None:
    if not raw_id or not secret:
        return None
    return hash_patreon_identifier(raw_id=raw_id, kind=kind, pepper=secret)


def _delivery_hash_material(
    *,
    event_type: str,
    raw_body: bytes,
    raw_member_id: str | None,
    raw_campaign_id: str | None,
    member_hash: bytes | None,
    campaign_hash: bytes | None,
    config: Any,
) -> bytes:
    member_reference = member_hash.hex() if member_hash else ("member-present" if raw_member_id else "member-unknown")
    campaign_reference = campaign_hash.hex() if campaign_hash else ("campaign-present" if raw_campaign_id else "campaign-unknown")
    return compute_patreon_delivery_hash(
        event_type=event_type,
        raw_body=raw_body,
        member_reference=member_reference,
        campaign_id=campaign_reference,
        pepper=_config_secret(config, "webhook_delivery_hash_pepper"),
    )


def _safe_webhook_metadata(
    *,
    event: str,
    outcome: str,
    request: Request | None,
    status_code: int,
    reason: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "event": event,
        "outcome": outcome,
        "route": _WEBHOOK_PATH,
        "method": _WEBHOOK_METHOD,
        "status_code": _safe_status_code(status_code),
        "auth_method": APIAuditLogger.infer_auth_method_for_path(_WEBHOOK_PATH) or "webhook",
    }
    if reason:
        metadata["reason"] = sanitize_patreon_log_value(reason)
    if details:
        for key, value in details.items():
            normalized_key = str(key).strip().lower().replace("-", "_")
            if normalized_key not in _SAFE_METADATA_DETAIL_KEYS:
                continue
            if normalized_key == "event_type":
                metadata[normalized_key] = _safe_event_type(value)
            elif normalized_key == "classification_status":
                candidate = str(value or "").strip().lower()
                metadata[normalized_key] = candidate if candidate in _SAFE_CLASSIFICATION_STATUSES else "unknown"
            elif normalized_key == "retry_after_seconds":
                retry_after = _safe_retry_after_seconds(value)
                if retry_after is not None:
                    metadata[normalized_key] = retry_after
            elif normalized_key == "status_code":
                metadata[normalized_key] = _safe_status_code(value)
            elif normalized_key in {"allowed_event", "duplicate", "is_complete", "resync_enqueued", "tier_map_miss", "unknown_tier"}:
                metadata[normalized_key] = bool(value)
            elif normalized_key == "reason":
                metadata[normalized_key] = sanitize_patreon_log_value(value)
    filtered = APIAuditLogger.filter_sensitive_data(metadata)
    return filtered if isinstance(filtered, dict) else metadata


async def capture_patreon_webhook_audit(
    event: str,
    *,
    outcome: str,
    request: Request | None = None,
    status_code: int = 200,
    reason: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> None:
    """Route-local audit seam; middleware owns durable API audit rows later.

    The raw request body is deliberately absent here.  The middleware exclusion
    helper remains the source of truth for raw-body audit capture.
    """

    safe_metadata = _safe_webhook_metadata(
        event=event,
        outcome=outcome,
        request=request,
        status_code=status_code,
        reason=reason,
        details=details,
    )
    tags = APIAuditLogger.generate_tags(_WEBHOOK_PATH, _WEBHOOK_METHOD, _safe_status_code(status_code), user_type=None)
    security_event = APIAuditLogger.is_security_event(_WEBHOOK_PATH, _WEBHOOK_METHOD, _safe_status_code(status_code))
    _ = (safe_metadata, tags, security_event)


async def record_patreon_webhook_activity(
    activity_type: ActivityType,
    *,
    event: str,
    outcome: str,
    request: Request | None,
    status_code: int = 200,
    reason: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> None:
    """Persist redacted Patreon webhook activity without provider internals."""

    try:
        from src.Util import activity_logger as activity_logger_module

        activity_logger_module.assert_patreon_activity_catalog_alignment()
        metadata = _safe_webhook_metadata(
            event=event,
            outcome=outcome,
            request=request,
            status_code=status_code,
            reason=reason,
            details=details,
        )
        activity_details = activity_logger_module.build_patreon_activity_details(event, **metadata)
        await _maybe_await(
            capture_patreon_webhook_audit(
                event,
                outcome=outcome,
                request=request,
                status_code=status_code,
                reason=reason,
                details=details,
            )
        )
        activity_logger_module.log_patreon_activity(
            activity_type,
            activity_details,
            user_id=None,
            ip_address=client_ip(request) if request is not None else None,
            user_agent=APIAuditLogger.sanitize_sensitive_text(user_agent(request)) if request is not None else None,
        )
    except Exception as exc:
        logger.debug("Patreon webhook activity logging failed: %s", type(exc).__name__)


async def _signature_failure_response(
    *,
    request: Request,
    event_type: str,
    status_code: int = 401,
    reason: str = "signature_invalid",
) -> JSONResponse:
    retry_after = None
    try:
        await _maybe_await(
            _current_rate_limiter().check_webhook_signature_failure(
                ip_address=client_ip(request),
                event_type=event_type,
                signature_digest=None,
            )
        )
    except PatreonRateLimitExceeded as exc:
        if _safe_int(getattr(exc, "limit", None), 0) > 0:
            status_code = 429
            retry_after = _safe_retry_after_seconds(getattr(exc, "retry_after", None)) or 1
            reason = "signature_failure_rate_limited"

    await record_patreon_webhook_activity(
        ActivityType.PATREON_WEBHOOK_REJECTED,
        event="webhook_rejected",
        outcome=reason,
        request=request,
        status_code=status_code,
        reason=reason,
        details={"event_type": event_type, "retry_after_seconds": retry_after},
    )
    return _webhook_json_response(
        status_code=status_code,
        message=_GENERIC_REJECTED_MESSAGE,
        retry_after_seconds=retry_after,
    )


@router.post(
    _WEBHOOK_PATH,
    status_code=200,
    responses={
        401: {"description": "`X-Patreon-Signature` is missing or does not match the raw body."},
        429: {"description": "Too many signature failures from this client; see `Retry-After`."},
        500: {"description": (
            "No durable outcome was confirmed. Retry the delivery."
        )},
        503: {"description": "Patreon webhooks are disabled or no webhook secret is configured."},
    },
    # The handler reads the raw bytes itself (the signature covers them exactly), so
    # FastAPI cannot infer the body; document it here.
    openapi_extra={
        "requestBody": {
            "required": True,
            "description": (
                "The Patreon webhook event (JSON:API member document) exactly as Patreon sent it. "
                "`X-Patreon-Signature` is verified against these raw bytes before any parsing, so "
                "the body must not be re-serialized."
            ),
            "content": {"application/json": {"schema": {"type": "object", "additionalProperties": True}}},
        }
    },
)
async def receive_patreon_webhook(request: Request) -> JSONResponse:
    """Schedule reconciliation of a signed Patreon member notification.

    The exact raw bytes must match the HMAC-MD5 in `X-Patreon-Signature`.
    The event in `X-Patreon-Event` selects supported member and pledge events.
    No bearer, cookie or session is used. A verified delivery returns `200`
    only after persisting a job, merging it with an existing job, recording
    an ignored event, or finding an already committed duplicate. A pending
    update can leave a historical tier visible until the worker reconciles.
    A paused worker delays publication. Unconfirmed storage returns `500`
    for redelivery. Invalid signatures receive `401` or `429` and an unavailable
    receiver returns `503`.
    """

    raw_body = await request.body()
    event_type = _safe_event_type(request.headers.get(constants.PATREON_WEBHOOK_EVENT_HEADER))
    signature = request.headers.get(constants.PATREON_WEBHOOK_SIGNATURE_HEADER)
    try:
        config = load_patreon_config()
    except PatreonConfigError:
        logger.warning("Patreon configuration is invalid; webhook delivery answered as unavailable")
        return _webhook_json_response(status_code=503, message=_GENERIC_UNAVAILABLE_MESSAGE)

    if not _webhook_feature_ready(config):
        return _webhook_json_response(status_code=503, message=_GENERIC_UNAVAILABLE_MESSAGE)

    if not verify_patreon_webhook_signature(
        raw_body=raw_body,
        signature=signature,
        secret=str(_string_field(config, "webhook_secret")),
    ):
        return await _signature_failure_response(request=request, event_type=event_type)

    allowed = _event_allowed(config, event_type)
    member = _payload_member(_parse_json_after_verification(raw_body)) if allowed else None
    raw_member_id = _string_field(member, "id")
    raw_campaign_id = _relationship_id(member, "campaign")
    raw_user_id = _relationship_id(member, "user")
    campaigns = getattr(config, "campaign_ids", ())
    if raw_campaign_id and campaigns and raw_campaign_id not in campaigns:
        allowed = False

    id_secret = _config_secret(config, "id_hmac_secret", "provider_sub_pepper")
    provider_secret = _config_secret(config, "provider_sub_pepper")
    if allowed and (not id_secret or not provider_secret):
        return _webhook_json_response(status_code=503, message=_GENERIC_UNAVAILABLE_MESSAGE)
    try:
        member_hash = _hash_identifier_or_none(raw_id=raw_member_id, kind="member", secret=id_secret)
        campaign_hash = _hash_identifier_or_none(raw_id=raw_campaign_id, kind="campaign", secret=id_secret)
        subject_hash = _hash_identifier_or_none(raw_id=raw_user_id, kind="user", secret=provider_secret)
        delivery_hash = _delivery_hash_material(
            event_type=event_type, raw_body=raw_body, raw_member_id=raw_member_id,
            raw_campaign_id=raw_campaign_id, member_hash=member_hash, campaign_hash=campaign_hash, config=config,
        )
        row = await _maybe_await(db_patreon.accept_patreon_webhook(
            delivery_id=f"pwhd-{uuid4().hex}", delivery_hash=delivery_hash,
            event_type=event_type, member_id_hash=member_hash, campaign_id_hash=campaign_hash,
            raw_body_sha256=raw_body_sha256(raw_body), provider_sub_hash=subject_hash, allowed=allowed,
            retention_days=getattr(config, "webhook_delivery_retention_days", 90),
            max_attempts=getattr(config, "sync_max_attempts", constants.DEFAULT_PATREON_SYNC_MAX_ATTEMPTS),
        ))
        outcome = row["delivery_status"]
        if outcome not in {"processed", "ignored", "replay"}:
            raise ValueError("Incomplete Patreon receipt")
    except Exception:
        logger.warning("Patreon webhook reconciliation was not committed")
        return _webhook_json_response(status_code=500, message=_GENERIC_RETRY_MESSAGE)

    duplicate = outcome == "replay"
    await record_patreon_webhook_activity(
        ActivityType.PATREON_WEBHOOK_REPLAY_IGNORED if duplicate else ActivityType.PATREON_WEBHOOK_RECEIVED,
        event="webhook_replay_ignored" if duplicate else "webhook_received",
        outcome=outcome, request=request, reason=row.get("reason") or outcome,
        details={"event_type": event_type, "allowed_event": allowed, "duplicate": duplicate,
                 "resync_enqueued": outcome == "processed"},
    )
    return _webhook_json_response(status_code=200)


def _assert_webhook_route_hardening() -> None:
    registered_paths = {str(getattr(route, "path", "")) for route in getattr(router, "routes", [])}
    if _WEBHOOK_PATH not in registered_paths:
        raise RuntimeError("Patreon webhook route is not registered on its isolated router")
    if any(path.startswith("/auth/patreon") for path in registered_paths):
        raise RuntimeError("Patreon webhook router must not expose auth/login routes")
    if not APIAuditLogger.is_raw_body_audit_excluded(_WEBHOOK_PATH):
        raise RuntimeError("Patreon webhook raw body must be excluded from API audit capture")
    exclusion_note = APIAuditLogger.raw_body_audit_exclusion_note(_WEBHOOK_PATH)
    if not isinstance(exclusion_note, Mapping) or "raw_body" in exclusion_note:
        raise RuntimeError("Patreon webhook audit exclusion note must not contain raw body bytes")


_assert_webhook_route_hardening()


__all__ = [
    "router",
    "capture_patreon_webhook_audit",
    "record_patreon_webhook_activity",
    "receive_patreon_webhook",
]
