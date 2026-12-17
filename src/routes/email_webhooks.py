"""Verify the original bytes and persist a minimal receipt before acknowledging Resend."""

from __future__ import annotations

import hmac
import logging
import re
from datetime import datetime, timezone
from typing import Any, Mapping

from fastapi import APIRouter, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from src.Util.db.db_email import apply_email_provider_event, receive_email_provider_event
from src.Util.email.config import load_email_config
from src.Util.email.provider import WebhookVerificationError
from src.Util.email.resend_provider import verify_resend_webhook
from src.Util.email.security import hash_email, normalize_email, single_recipient


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/webhooks/email", tags=["Email Webhooks"])
REQUIRED_SVIX_HEADERS = ("svix-id", "svix-timestamp", "svix-signature")
_OPAQUE_ID = re.compile(r"[A-Za-z0-9_.:-]{1,255}")
_EFFECTS = {
    "sent": "sent", "email.sent": "sent",
    "delivered": "delivered", "email.delivered": "delivered", "delivery.delivered": "delivered",
    "bounced": "bounced", "bounce": "bounced", "hard_bounce": "bounced", "email.bounced": "bounced",
    "complaint": "complained", "complained": "complained", "email.complained": "complained",
    "email.suppressed": "suppressed",
}
_OBSERVED = frozenset({"email.scheduled", "email.delivery_delayed", "email.opened", "email.clicked",
                       "email.failed", "email.received"})


def _event_time(event, timestamp: str) -> datetime:
    value = event.get("created_at")
    if isinstance(value, str):
        try:
            instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if instant.tzinfo is not None and instant.year >= 1000:
                return instant.astimezone(timezone.utc).replace(tzinfo=None)
        except (ValueError, OverflowError):
            pass
    return datetime.fromtimestamp(int(timestamp), timezone.utc).replace(tzinfo=None)


def _receipt(event: Mapping[str, Any], headers: Mapping[str, str], raw_body: bytes) -> dict:
    """Call only after signature verification. Never retain the body or arbitrary metadata."""
    config = load_email_config(validate_real_send_guard=False)
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    kind = str(event.get("type") or event.get("event") or event.get("event_type") or "").lower()
    effect = _EFFECTS.get(kind)
    state, reason = ("pending", None) if effect else ("ignored", "unsupported_type")
    if effect == "bounced":
        bounce = data.get("bounce")
        subtype = str(bounce.get("type", "")).lower() if isinstance(bounce, dict) else ""
        if subtype == "temporary":
            state, reason, effect = "ignored", "temporary_bounce", "temporary_bounce"
        elif subtype != "permanent" and not (kind == "hard_bounce" and not subtype):
            state, reason = "review", "unclassified_bounce"

    external = data.get("email_id") or data.get("provider_message_id") or event.get("email_id")
    if not isinstance(external, str) or not _OPAQUE_ID.fullmatch(external):
        external = None
        if state == "pending":
            state, reason = "review", "missing_external_id"
    claimed = data.get("email_message_id") or event.get("email_message_id")
    if claimed is not None and (not isinstance(claimed, str) or len(claimed) > 64 or not _OPAQUE_ID.fullmatch(claimed)):
        claimed, state, reason = None, "review", "invalid_local_reference"
    tags = data.get("tags")
    ref = tags.get("delivery_ref") if isinstance(tags, dict) else None
    if ref is not None and (not isinstance(ref, str) or not re.fullmatch(r"[0-9a-f]{32}", ref)):
        ref, state, reason = None, "review", "invalid_delivery_reference"

    recipient_hash = None
    recipient = data.get("to", data.get("recipient", data.get("recipient_email")))
    if recipient is not None:
        if isinstance(recipient, list) and len(recipient) == 1:
            recipient = recipient[0]
        if isinstance(recipient, str) and single_recipient(normalize_email(recipient)):
            recipient_hash = hash_email(recipient, pepper=config.hash_pepper_bytes)
        else:
            state, reason = "review", "ambiguous_recipient"

    return {
        "provider": "resend", "provider_event_id": headers["svix-id"],
        "event_digest": hmac.digest(config.idempotency_pepper_bytes, b"resend-event-v1\0"+raw_body, "sha256"),
        "event_type": effect or (kind if kind in _OBSERVED else "unsupported"),
        "occurred_at": _event_time(event, headers["svix-timestamp"]),
        "provider_message_id": external, "claimed_message_id": claimed,
        "recipient_hash": recipient_hash, "delivery_ref": ref, "status": state, "reason": reason,
    }


def _persist(event, headers, raw_body):
    row = receive_email_provider_event(**_receipt(event, headers, raw_body))
    if not row or row.get("receipt_status") not in {"pending", "applied", "ignored", "review"}:
        raise RuntimeError("Receipt not confirmed")
    if row.get("has_conflict"):
        logger.warning("Incompatible signed email delivery duplicate")
    if row["receipt_status"] == "pending" and not row.get("duplicate_count"):
        try:
            apply_email_provider_event(provider="resend", provider_event_id=headers["svix-id"])
        except Exception:
            # The receipt already committed. The worker retries independently of delivery.
            logger.warning("Verified email event awaiting reconciliation")


@router.post(
    "/resend",
    status_code=200,
    response_class=Response,
    summary="Receive Resend delivery webhook",
    openapi_extra={"requestBody": {"required": True, "description": "Original signed JSON bytes",
                                  "content": {"application/json": {"schema": {"type": "object"}}}}},
    responses={
        200: {"description": "Signed receipt persisted, including duplicates and ignored events."},
        400: {"description": "Missing headers, invalid signature or malformed signed event."},
        413: {"description": "Request exceeds the application body limit."},
        503: {"description": "Verification unavailable or durable receipt not confirmed. Retry delivery."},
    },
)
async def resend_email_webhook(request: Request) -> Response:
    """Verify one Resend event with the signed Svix delivery ID and original bytes.

    No access token is required. Pass `svix-id`, `svix-timestamp` and `svix-signature`
    exactly once. A 200 confirms durable receipt. Events can precede the dispatch
    acknowledgment, so matching and delivery state changes may complete later.
    """
    headers = request.headers
    if (any(len(headers.getlist(key)) != 1 or not headers[key] for key in REQUIRED_SVIX_HEADERS)
            or not _OPAQUE_ID.fullmatch(headers["svix-id"])
            or not re.fullmatch(r"\d{1,12}", headers["svix-timestamp"])):
        raise HTTPException(400, "Invalid webhook signature")
    raw_body = await request.body()
    try:
        events = verify_resend_webhook(raw_body, headers)
        if len(events) != 1 or not isinstance(events[0], Mapping):
            raise WebhookVerificationError("Expected one event")
    except WebhookVerificationError:
        raise HTTPException(400, "Invalid webhook signature") from None
    except Exception:
        logger.warning("Email event verification unavailable")
        raise HTTPException(503, "Webhook verification unavailable") from None
    try:
        await run_in_threadpool(_persist, events[0], headers, raw_body)
    except Exception:
        logger.warning("Email event receipt unavailable")
        raise HTTPException(503, "Webhook receipt unavailable") from None
    return Response(status_code=200)
