"""Stripe webhook receiver for provider-agnostic billing facts.

This router reads exact raw request bytes before JSON parsing, verifies the
Stripe signature, records privacy-preserving delivery evidence, classifies only
the approved MVP allow-list, and keeps all responses neutral/redacted.

A purchase is written from its event. A subscription is not: Stripe does not deliver
events in order, so a subscription event only says which subscription changed, and its
current state is read from the Stripe API before it is stored.

Trace: SDD change ``provider-agnostic-billing-stripe`` Phase 7 tasks 7.2, 7.3,
and 7.4.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import logging
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Annotated, Any, Mapping

from fastapi import APIRouter, Path, Request
from fastapi.responses import JSONResponse

from src.Util import auth_constants as constants
from src.Util.activity_logger import ActivityType
from src.Util.api_audit_logger import APIAuditLogger
from src.Util.billing import sync as billing_sync
from src.Util.billing.config import load_billing_config
from src.Util.billing.provider import BillingClassificationResult, VerifiedProviderEvent
from src.Util.billing.redaction import assert_no_billing_forbidden_fields, redact_billing_sensitive_data, sanitize_billing_sensitive_text
from src.Util.billing.security import provider_ref_evidence, provider_ref_hmac_or_none
from src.Util.db import db_billing
from src.Util.db_error_wrapper import is_procedure_rejection
from src.Util.email.route_support import client_ip, user_agent
from src.Util.error_handler import ConflictError, rate_limit_headers
from src.Util.stripe import classifier as stripe_classifier
from src.Util.stripe import subscription_facts
from src.Util.stripe import webhooks as stripe_webhook_adapter
from src.Util.stripe.account import (
    StripeAccountNotReadyError,
    get_stripe_account_secrets_for_group,
    get_stripe_client_for_group,
)
from src.Util.stripe.client import StripeAPIError
from src.Util.stripe.config import load_stripe_config
from src.Util.stripe.rate_limit import StripeRateLimitExceeded, StripeRateLimiter


logger = logging.getLogger(__name__)

router = APIRouter(tags=["Stripe Webhooks"])

# Route-local seams for tests and later worker integration.
rate_limiter = None
record_webhook_delivery = db_billing.record_webhook_delivery
mark_webhook_delivery = db_billing.mark_webhook_delivery
observe_subscription = db_billing.observe_subscription
record_purchase_event = db_billing.record_purchase_event
upsert_customer = db_billing.upsert_customer
resolve_user_project = db_billing.resolve_user_project
resolve_user_billing_group = db_billing.resolve_user_billing_group
resolve_event_scope = db_billing.resolve_event_scope
get_billing_group_by_hash = db_billing.get_billing_group_by_hash
get_billing_group_operational_credentials = db_billing.get_billing_group_operational_credentials
enqueue_sync_job = billing_sync.enqueue_sync_job
classify_stripe_event = stripe_classifier.classify_stripe_event
build_verified_provider_event = stripe_webhook_adapter.build_verified_provider_event


def _read_subscription_from_stripe(*, billing_group_id: str, subscription_id: str, stripe_config: Any) -> dict[str, Any]:
    """Read one subscription with the billing group's own Stripe key.

    Blocking: it loads the group's credentials and calls Stripe, so it runs on a reader
    thread, never on the event loop. One attempt with a short HTTP timeout: Stripe is
    waiting for the webhook's answer, and a sync job covers a read that fails.
    """

    client = get_stripe_client_for_group(
        billing_group_id=billing_group_id,
        decryption_keys_by_id=load_billing_config().decryption_keys_by_id,
        stripe_global_config=stripe_config,
        timeout_seconds=constants.STRIPE_WEBHOOK_SUBSCRIPTION_READ_TIMEOUT_SECONDS,
        max_network_retries=0,
    )
    return client.retrieve_subscription(subscription_id)


read_subscription = _read_subscription_from_stripe

_SUBSCRIPTION_READ_EXECUTOR = ThreadPoolExecutor(
    max_workers=constants.STRIPE_WEBHOOK_SUBSCRIPTION_READ_MAX_THREADS,
    thread_name_prefix="stripe-webhook-read",
)

_WEBHOOK_PATH = constants.STRIPE_WEBHOOK_ROUTE
_WEBHOOK_PATH_GROUP = constants.STRIPE_WEBHOOK_ROUTE + "/{billing_group_hash}"
_WEBHOOK_METHOD = "POST"
_GENERIC_ACCEPTED_BODY = {"success": True, "status": "accepted"}
_GENERIC_REJECTED_MESSAGE = "Webhook rejected."
_GENERIC_UNAVAILABLE_MESSAGE = "Webhook unavailable."
_SAFE_METADATA_KEYS = frozenset(
    {
        "allowed_event",
        "classification_status",
        "duplicate",
        "event_type",
        "ignored",
        "reason",
        "resync_enqueued",
        "status_code",
    }
)
_SAFE_EVENT_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:_-.")

# How an accepted delivery ended, as stored in billing_webhook_deliveries.status. Only
# `processed` is final: Stripe delivering any other event again gets it processed again.
_DELIVERY_PROCESSED = "processed"  # facts written
_DELIVERY_IGNORED = "ignored"  # event type not handled or disabled; nothing written
_DELIVERY_RESYNC_REQUIRED = "resync_required"  # not written, but a sync job will repair it
_DELIVERY_FAILED = "failed"  # not written and nothing queued

# What the delivery ledger says to do with a verified delivery.
_DECISION_PROCESS = "process"
_DECISION_DUPLICATE = "duplicate"
_DECISION_IN_PROGRESS = "in_progress"

# What happened to the fact an event carries.
_PERSIST_NOT_APPLICABLE = "not_applicable"  # the event names no object api.auth keeps
_PERSIST_WRITTEN = "written"
_PERSIST_UNATTRIBUTABLE = "unattributable"  # no local user, group or project to write it for
_PERSIST_REJECTED = "rejected"  # the database refused it; repeating the write fails the same way
_PERSIST_UNAVAILABLE = "unavailable"  # the write could not be done now; a retry can succeed

_FAMILY_SUBSCRIPTION = "subscription"
_FAMILY_PURCHASE = "purchase"

# How reading a subscription from Stripe ended.
_READ_OK = "ok"
_READ_NOT_FOUND = "not_found"  # Stripe has no such subscription: asking again gives the same answer
_READ_UNAVAILABLE = "unavailable"  # no answer in time, or an error that a later read can get past


class WebhookScopeConflict(ValueError):
    """Signed references disagree with the authenticated billing scope."""


class WebhookScopeUnavailable(RuntimeError):
    """Ownership could not be checked; the delivery must remain retryable."""


class DeliveryLedgerUnavailable(RuntimeError):
    """The delivery could not be recorded; nothing was processed and Stripe must retry."""


@dataclass(frozen=True)
class _PersistResult:
    outcome: str  # one of the _PERSIST_* values
    reason: str  # fixed code for the delivery ledger and logs; never provider data
    family: str | None = None  # _FAMILY_SUBSCRIPTION or _FAMILY_PURCHASE
    # Local ids that already exist, so a sync job for this event can be typed.
    fact: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _WriteTarget:
    """The local user, group and customer an event's fact is written for."""

    user_id: str
    group_id: str
    customer_id: str | None
    customer_error: Exception | None = None  # why the customer could not be stored, if it could not


@dataclass(frozen=True)
class _SubscriptionRead:
    outcome: str  # one of the _READ_* values
    started_at: datetime  # taken before the call; orders concurrent reads in the database
    subscription: Mapping[str, Any] = field(default_factory=dict, repr=False)


# --------------------------------------------------------------------------- OpenAPI documentation
# The handlers read the raw body and the signature header from the Request themselves, so the
# body and header are declared here for the schema only. Webhooks carry no security scheme:
# the Stripe signature is the credential.
def _webhook_openapi_extra(*, secret_label: str) -> dict[str, Any]:
    return {
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "description": "Raw Stripe event, verified byte-for-byte against Stripe-Signature",
                    }
                }
            },
        },
        "parameters": [
            {
                "name": constants.STRIPE_WEBHOOK_SIGNATURE_HEADER,
                "in": "header",
                "required": True,
                "schema": {"type": "string"},
                "description": f"Stripe signature (`t=...,v1=...`) over the exact raw body, made with {secret_label}.",
            }
        ],
    }


_WEBHOOK_RESPONSES: dict[int | str, dict[str, Any]] = {
    200: {
        "description": (
            "`{\"success\": true, \"status\": ...}` with `accepted` (processed, queued for resync, or not "
            "attributable to any user), `ignored_noop` (event type not handled or not in "
            "`STRIPE_ALLOWED_WEBHOOK_EVENTS`, or an invoice or Checkout without a subscription), or "
            "`duplicate_replay_accepted` (already processed)."
        )
    },
    401: {
        "description": (
            "`{\"success\": false, \"message\": \"Webhook rejected.\"}`: the signature, timestamp, JSON body, "
            "event id, or event `api_version` check failed."
        )
    },
    403: {"description": "Webhook rejected: billing ownership references disagree."},
    429: {"description": "Too many signature failures from this client IP; retry after `Retry-After`."},
    500: {
        "description": (
            "`{\"success\": false, \"message\": \"Webhook unavailable.\"}`: the delivery could not be recorded, "
            "or its facts could not be written and no sync job can repair them. Stripe retries the event and the "
            "retry is processed."
        )
    },
}


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _plain_mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return {str(key): item for key, item in value.items()}
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        try:
            dumped = model_dump()
        except Exception:
            dumped = None
        if isinstance(dumped, Mapping):
            return {str(key): item for key, item in dumped.items()}
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            dumped = to_dict()
        except Exception:
            dumped = None
        if isinstance(dumped, Mapping):
            return {str(key): item for key, item in dumped.items()}
    return {}


def _string_field(value: Any, *names: str, default: str | None = None) -> str | None:
    for name in names:
        candidate = value.get(name, None) if isinstance(value, Mapping) else getattr(value, name, None)
        if candidate is None:
            continue
        text = str(candidate).strip()
        if text:
            return text
    return default


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value if value is not None else "").strip().lower() in {"1", "true", "yes", "on"}


def _safe_status_code(value: Any, default: int = 200) -> int:
    status_code = _safe_int(value, default)
    return status_code if 100 <= status_code <= 599 else default


def _safe_retry_after_seconds(value: Any) -> int | None:
    if value is None:
        return None
    retry_after = _safe_int(value, 0)
    return max(1, retry_after) if retry_after > 0 else None


def _safe_event_type(value: Any) -> str:
    text = str(value or "").strip()[:100]
    if not text or any(char not in _SAFE_EVENT_CHARS for char in text):
        return "unknown"
    return text


def _webhook_json_response(
    *,
    status_code: int = 200,
    status: str = "accepted",
    message: str | None = None,
    retry_after_seconds: int | None = None,
) -> JSONResponse:
    safe_status = _safe_status_code(status_code)
    if safe_status < 400:
        content = {"success": True, "status": _safe_event_type(status) if status else "accepted"}
    else:
        content = {"success": False, "message": message or _GENERIC_REJECTED_MESSAGE}
    redacted = redact_billing_sensitive_data(content)
    assert_no_billing_forbidden_fields(redacted)
    retry_after = _safe_retry_after_seconds(retry_after_seconds)
    return JSONResponse(
        status_code=safe_status,
        content=redacted,
        headers=rate_limit_headers(retry_after) if retry_after is not None else None,
    )


def _current_rate_limiter() -> StripeRateLimiter:
    return rate_limiter or StripeRateLimiter()


def _event_hmac_secret() -> str | None:
    """Webhook event dedupe/idempotency HMAC secret — ``BILLING_ID_HMAC_SECRET`` only.

    Billing signing secrets rotate per account. A separate HMAC secret keeps event
    fingerprints stable across rotation; a missing secret returns a neutral 503.
    """
    try:
        return load_billing_config().id_hmac_secret or None
    except Exception:
        return None


def _safe_webhook_metadata(
    *,
    event: str,
    outcome: str,
    request: Request | None,
    status_code: int,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "event": _safe_event_type(event),
        "outcome": sanitize_billing_sensitive_text(outcome) or "unknown",
        "route": _WEBHOOK_PATH,
        "method": _WEBHOOK_METHOD,
        "status_code": _safe_status_code(status_code),
        "auth_method": APIAuditLogger.infer_auth_method_for_path(_WEBHOOK_PATH) or "webhook",
    }
    if details:
        for key, value in details.items():
            normalized_key = str(key).strip().lower().replace("-", "_")
            if normalized_key not in _SAFE_METADATA_KEYS:
                continue
            if normalized_key == "event_type":
                metadata[normalized_key] = _safe_event_type(value)
            elif normalized_key == "classification_status":
                metadata[normalized_key] = _safe_event_type(value)
            elif normalized_key == "status_code":
                metadata[normalized_key] = _safe_status_code(value)
            elif normalized_key in {"allowed_event", "duplicate", "ignored", "resync_enqueued"}:
                metadata[normalized_key] = bool(value)
            else:
                metadata[normalized_key] = sanitize_billing_sensitive_text(value)
    filtered = APIAuditLogger.filter_sensitive_data(metadata)
    return filtered if isinstance(filtered, dict) else metadata


async def capture_stripe_webhook_audit(
    event: str,
    *,
    outcome: str,
    request: Request | None = None,
    status_code: int = 200,
    details: Mapping[str, Any] | None = None,
) -> None:
    """Route-local audit seam; middleware owns durable audit rows later."""

    safe_metadata = _safe_webhook_metadata(
        event=event,
        outcome=outcome,
        request=request,
        status_code=status_code,
        details=details,
    )
    tags = APIAuditLogger.generate_tags(_WEBHOOK_PATH, _WEBHOOK_METHOD, _safe_status_code(status_code), user_type=None)
    security_event = APIAuditLogger.is_security_event(_WEBHOOK_PATH, _WEBHOOK_METHOD, _safe_status_code(status_code))
    _ = (safe_metadata, tags, security_event)


async def record_stripe_webhook_activity(
    activity_type: ActivityType,
    *,
    event: str,
    outcome: str,
    request: Request | None,
    status_code: int = 200,
    details: Mapping[str, Any] | None = None,
) -> None:
    """Best-effort redacted activity seam without raw provider data."""

    try:
        from src.Util import activity_logger as activity_logger_module

        activity_logger_module.assert_billing_activity_catalog_alignment()
        metadata = _safe_webhook_metadata(
            event=event,
            outcome=outcome,
            request=request,
            status_code=status_code,
            details=details,
        )
        activity_details = activity_logger_module.build_billing_activity_details(event, **metadata)
        await _maybe_await(capture_stripe_webhook_audit(event, outcome=outcome, request=request, status_code=status_code, details=details))
        # Phase 7 only reserves the route-local seam. Durable logging is guarded
        # to avoid DB side effects during raw webhook verification.
        _ = (activity_type, activity_details, client_ip(request), user_agent(request))
    except Exception as exc:
        logger.debug("Stripe webhook activity logging failed: %s", type(exc).__name__)


async def _signature_failure_response(*, request: Request, event_type: str, status_code: int = 401, reason: str = "signature_invalid") -> JSONResponse:
    retry_after = None
    try:
        await _maybe_await(
            _current_rate_limiter().check_webhook_signature_failure(
                ip_address=client_ip(request),
                event_type=event_type,
                signature_digest=None,
            )
        )
    except StripeRateLimitExceeded as exc:
        if getattr(exc, "limit", None) == 0:
            logger.debug("Stripe signature failure limiter unavailable: %s", getattr(exc, "bucket", "unknown"))
        else:
            status_code = 429
            retry_after = _safe_retry_after_seconds(getattr(exc, "retry_after", None)) or 1
            reason = "signature_failure_rate_limited"
    except Exception as exc:
        logger.debug("Stripe signature failure limiter unavailable: %s", type(exc).__name__)

    await record_stripe_webhook_activity(
        ActivityType.STRIPE_WEBHOOK_REJECTED,
        event="webhook_rejected",
        outcome=reason,
        request=request,
        status_code=status_code,
        details={"event_type": event_type, "status_code": status_code},
    )
    return _webhook_json_response(status_code=status_code, message=_GENERIC_REJECTED_MESSAGE, retry_after_seconds=retry_after)


async def _record_delivery_ledger(
    event: VerifiedProviderEvent, *, billing_group_id: str, status: str, reason: str
) -> dict[str, Any]:
    """Record the delivery and return the ledger row that says what to do with it.

    The database is the only record of what was delivered. If the row cannot be written the
    event is not processed, so a delivery is never handled without a trace of it.
    """

    try:
        row = await _maybe_await(
            record_webhook_delivery(
                delivery_id=f"bwhd-{uuid.uuid4().hex}",
                provider=constants.STRIPE_PROVIDER_NAME,
                billing_group_id=billing_group_id,
                provider_event_id_hmac=event.event_id_hmac,
                provider_event_id_fingerprint=event.event_id_fingerprint,
                event_type=event.event_type,
                raw_body_sha256=event.raw_body_sha256,
                signature_valid=True,
                status=status,
                sanitized_metadata={"route": _WEBHOOK_PATH, "reason": reason},
            )
        )
    except Exception as exc:
        raise DeliveryLedgerUnavailable() from exc
    item = _plain_mapping(row)
    if not item:
        raise DeliveryLedgerUnavailable()
    return item


def _delivery_decision(delivery: Mapping[str, Any]) -> str:
    """Read the ledger row: process this delivery, acknowledge a duplicate, or wait for the one in flight."""

    if str(delivery.get("delivery_status") or "").strip().lower() != "replay":
        return _DECISION_PROCESS
    return _DECISION_IN_PROGRESS if _truthy(delivery.get("in_progress")) else _DECISION_DUPLICATE


async def _mark_delivery(delivery: Mapping[str, Any], status: str, reason: str) -> None:
    """Record how an accepted delivery ended.

    Best effort. A delivery whose outcome is not recorded stays unfinished, so the ledger
    accepts the same event again once its lease runs out.
    """

    delivery_id = _string_field(delivery, "delivery_id")
    if not delivery_id:
        return
    try:
        await _maybe_await(mark_webhook_delivery(delivery_id=delivery_id, status=status, reason=reason))
    except Exception as exc:
        logger.warning("Stripe webhook delivery outcome was not recorded: %s", type(exc).__name__)


def _event_object(event: Mapping[str, Any]) -> Mapping[str, Any]:
    data = event.get("data") if isinstance(event.get("data"), Mapping) else {}
    obj = data.get("object") if isinstance(data, Mapping) and isinstance(data.get("object"), Mapping) else {}
    return obj if isinstance(obj, Mapping) else {}


def _invoice_subscription_details(obj: Mapping[str, Any]) -> Mapping[str, Any]:
    """An invoice's subscription details: `parent.subscription_details` since Stripe API 2025-03-31."""

    parent = obj.get("parent")
    if isinstance(parent, Mapping) and isinstance(parent.get("subscription_details"), Mapping):
        return parent["subscription_details"]
    details = obj.get("subscription_details")
    return details if isinstance(details, Mapping) else {}


def _event_metadata(event: Mapping[str, Any]) -> dict[str, Any]:
    """The event object's metadata; invoices fall back to their subscription's metadata."""

    obj = _event_object(event)
    merged: dict[str, Any] = {}
    subscription_metadata = _invoice_subscription_details(obj).get("metadata")
    if isinstance(subscription_metadata, Mapping):
        merged.update({str(key): value for key, value in subscription_metadata.items()})
    own_metadata = obj.get("metadata")
    if isinstance(own_metadata, Mapping):
        merged.update({str(key): value for key, value in own_metadata.items() if value not in (None, "")})
    return merged


def _provider_ref_evidence(raw_id: str | None, *, kind: str) -> dict[str, Any] | None:
    return provider_ref_evidence(raw_id, kind=kind, config=load_billing_config(), provider=constants.STRIPE_PROVIDER_NAME)


def _id_field(value: Any) -> str | None:
    """A Stripe reference field is an id string, or the expanded object carrying `id`."""

    if isinstance(value, Mapping):
        return _string_field(value, "id")
    return _string_field({"value": value}, "value")


def _subscription_provider_id(event: VerifiedProviderEvent) -> str | None:
    obj = _event_object(event.payload)
    object_type = str(obj.get("object") or "").strip().lower()
    if object_type == "subscription":
        return _string_field(obj, "id")
    if object_type == "invoice":
        return _id_field(_invoice_subscription_details(obj).get("subscription")) or _id_field(obj.get("subscription"))
    return _id_field(obj.get("subscription"))


def _payment_intent_provider_id(event: VerifiedProviderEvent) -> str | None:
    return _id_field(_event_object(event.payload).get("payment_intent"))


def _charge_provider_id(event: VerifiedProviderEvent) -> str | None:
    obj = _event_object(event.payload)
    object_type = str(obj.get("object") or "").strip().lower()
    if object_type == "charge":
        return _string_field(obj, "id")
    return _id_field(obj.get("charge"))


def _customer_provider_id(event: VerifiedProviderEvent) -> str | None:
    return _id_field(_event_object(event.payload).get("customer"))


def _price_provider_id(event: VerifiedProviderEvent) -> str | None:
    obj = _event_object(event.payload)
    if str(obj.get("object") or "").strip().lower() != "subscription":
        return None
    items = obj.get("items")
    data = items.get("data") if isinstance(items, Mapping) else None
    if isinstance(data, list) and data and isinstance(data[0], Mapping):
        return _id_field(data[0].get("price"))
    return None


def _checkout_ref_from_event(event: VerifiedProviderEvent, metadata: Mapping[str, Any]) -> str | None:
    ref = _string_field(metadata, "api_auth_checkout_ref", "checkout_ref")
    if ref:
        return ref
    obj = _event_object(event.payload)
    if str(obj.get("object") or "").strip().lower() == "checkout.session":
        # Checkout sets client_reference_id to the checkout ref.
        candidate = _string_field(obj, "client_reference_id")
        if candidate and candidate.startswith("bco-"):
            return candidate
    return None


async def _upsert_customer_from_event(
    *,
    event: VerifiedProviderEvent,
    scope: Mapping[str, Any],
    billing_group_id: str,
) -> str | None:
    raw_customer_id = _customer_provider_id(event)
    evidence = _provider_ref_evidence(raw_customer_id, kind="customer_id")
    user_id = _string_field(scope, "user_id")
    if evidence is None or not user_id or not billing_group_id:
        return None
    customer_id = f"bcustrow-{uuid.uuid4().hex[:24]}"
    customer_ref = _string_field(_event_metadata(event.payload), "customer_ref", "api_auth_customer_ref") or f"bcust-{uuid.uuid4().hex}"
    row = await _maybe_await(
        upsert_customer(
            customer_id=customer_id,
            user_id=user_id,
            billing_group_id=billing_group_id,
            provider=constants.STRIPE_PROVIDER_NAME,
            customer_ref=customer_ref,
            provider_customer_id_ciphertext=evidence["ciphertext"],
            provider_customer_id_hmac=evidence["hmac"],
            provider_customer_id_fingerprint=evidence["fingerprint"],
            provider_ref_key_id=evidence["key_id"],
            status="active",
            safe_metadata={"route": _WEBHOOK_PATH, "contract_version": 2},
        )
    )
    return _string_field(_plain_mapping(row), "customer_id") or customer_id


def _invalidate_user_sessions(user_id: str | None) -> None:
    """Best-effort: drop the user's derived ``session_full:*`` entries so the next validate
    recomputes the plan.

    The ``session:*`` access sessions are auth state, not a cache, and stay valid: a plan
    transition must not sign the user out.
    """
    if not user_id:
        return
    try:
        from src.Util.cache_manager import cache_manager

        cache_manager.invalidate_user_full_sessions(user_id)
    except Exception as exc:
        logger.debug("Session cache invalidation after billing transition skipped: %s", type(exc).__name__)


async def _resolve_scope_from_metadata(metadata: Mapping[str, Any]) -> dict[str, Any] | None:
    """Resolve `user_hash` + `project_hash` metadata to internal ids; None when they do not resolve.

    Never invents ids: an event that cannot be tied to a real user writes no fact.
    """

    user_hash = _string_field(metadata, "user_hash")
    project_hash = _string_field(metadata, "project_hash")
    if not user_hash or not project_hash:
        return None
    try:
        row = await _maybe_await(resolve_user_billing_group(user_hash=user_hash, project_hash=project_hash))
    except Exception as exc:
        raise WebhookScopeUnavailable() from exc
    item = _plain_mapping(row)
    if item and item.get("user_id") and item.get("project_id"):
        return item
    return None


async def _lookup_event_refs(
    event: VerifiedProviderEvent,
    metadata: Mapping[str, Any],
    *,
    billing_group_id: str | None,
) -> dict[str, Any]:
    """Map the event's checkout ref and provider ids to rows api.auth already stored."""

    config = load_billing_config()
    provider = constants.STRIPE_PROVIDER_NAME
    lookup_args = {
        "checkout_ref": _checkout_ref_from_event(event, metadata),
        "subscription_id_hmac": provider_ref_hmac_or_none(_subscription_provider_id(event), kind="subscription_id", config=config, provider=provider),
        "payment_intent_id_hmac": provider_ref_hmac_or_none(_payment_intent_provider_id(event), kind="payment_intent_id", config=config, provider=provider),
        "charge_id_hmac": provider_ref_hmac_or_none(_charge_provider_id(event), kind="charge_id", config=config, provider=provider),
        "customer_id_hmac": provider_ref_hmac_or_none(_customer_provider_id(event), kind="customer_id", config=config, provider=provider),
        "price_id_hmac": provider_ref_hmac_or_none(_price_provider_id(event), kind="price_id", config=config, provider=provider),
        "customer_ref": _string_field(metadata, "api_auth_customer_ref", "customer_ref"),
        "subscription_ref": _string_field(metadata, "api_auth_subscription_ref", "subscription_ref"),
        "purchase_ref": _string_field(metadata, "api_auth_purchase_ref", "purchase_ref"),
    }
    if not any(lookup_args.values()):
        return {}
    try:
        row = await _maybe_await(resolve_event_scope(provider=provider, billing_group_id=billing_group_id, **lookup_args))
    except ConflictError as exc:
        raise WebhookScopeConflict() from exc
    except Exception as exc:
        raise WebhookScopeUnavailable() from exc
    return _plain_mapping(row)


async def _resolve_event_scope(
    event: VerifiedProviderEvent,
    metadata: Mapping[str, Any],
    *,
    billing_group_id: str | None,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Return (scope, lookup): who the event belongs to, and the local rows it maps to.

    Metadata identifies the user and project when the object carries it (Checkout copies it
    onto the Subscription and PaymentIntent). Rows matched by the checkout ref or by a
    provider id are authoritative for the user and group; disputes and older objects without
    metadata resolve through them alone. Contradictions fail closed. A historical
    checkout can prove the original project/group after that project is reassigned.
    """

    for name in ("customer_ref", "subscription_ref", "purchase_ref", "checkout_ref"):
        first = _string_field(metadata, "api_auth_" + name)
        second = _string_field(metadata, name)
        if first and second and first != second:
            raise WebhookScopeConflict()
    metadata_scope = await _resolve_scope_from_metadata(metadata)
    lookup = await _lookup_event_refs(
        event,
        metadata,
        billing_group_id=billing_group_id or _string_field(metadata_scope or {}, "billing_group_id"),
    )
    lookup_user_id = _string_field(lookup, "user_id")
    if not lookup_user_id:
        if metadata_scope and _string_field(metadata_scope, "billing_group_id") != billing_group_id:
            raise WebhookScopeConflict()
        return metadata_scope, lookup
    if (_string_field(lookup, "billing_group_id") != billing_group_id
            or _string_field(lookup, "provider", default="stripe") != constants.STRIPE_PROVIDER_NAME):
        raise WebhookScopeConflict()
    for key in ("user_id", "project_id"):
        if metadata_scope and lookup.get(key) and metadata_scope.get(key) != lookup[key]:
            raise WebhookScopeConflict()
    # Resolved ids above are authoritative. Hash matching in MySQL is case
    # insensitive; do not reject a client spelling that already resolved to those
    # same ids. Check unresolved metadata too, tolerating old masked projects.
    if not metadata_scope:
        for key in ("user_hash", "project_hash"):
            supplied = _string_field(metadata, key)
            masked_legacy_project = key == "project_hash" and supplied == "***FILTERED***"
            if (supplied and not masked_legacy_project
                    and supplied.casefold() != str(lookup.get(key) or "").casefold()):
                raise WebhookScopeConflict()
    if metadata_scope and _string_field(metadata_scope, "billing_group_id") != billing_group_id:
        if not (_truthy(lookup.get("historical_checkout_verified"))
                and lookup.get("checkout_project_id") == metadata_scope.get("project_id")):
            raise WebhookScopeConflict()
    scope = dict(metadata_scope or {})
    for key in ("user_id", "project_id", "billing_group_id"):
        value = _string_field(lookup, key)
        if value:
            scope[key] = value
    return scope, lookup


async def _group_sync_enabled(billing_group_id: str) -> bool:
    """Whether the group's own ``sync_enabled`` capability is on; fail-closed on any miss."""

    try:
        row = await _maybe_await(get_billing_group_operational_credentials(id=billing_group_id))
    except Exception as exc:
        logger.debug("Billing group sync capability unavailable: %s", type(exc).__name__)
        return False
    return _truthy(_plain_mapping(row).get("sync_enabled"))


async def _enqueue_resync_for_event(
    *,
    event: VerifiedProviderEvent,
    classification: BillingClassificationResult,
    reason: str,
    scope: Mapping[str, Any] | None,
    persisted_fact: Mapping[str, Any] | None = None,
) -> bool:
    fact = _plain_mapping(persisted_fact)
    user_id = _string_field(scope or {}, "user_id")
    billing_group_id = _string_field(fact, "billing_group_id") or _string_field(scope or {}, "billing_group_id")
    if not user_id or not billing_group_id:
        # The worker resolves what to fetch from the user and group; without them a job can only fail.
        logger.debug("Stripe webhook resync skipped: event scope unresolved")
        return False
    job_type = _string_field(fact, "job_type")
    subscription_id = _string_field(fact, "subscription_id")
    purchase_id = _string_field(fact, "purchase_id")
    customer_id = _string_field(fact, "customer_id")
    if job_type not in {billing_sync.JOB_TYPE_SUBSCRIPTION, billing_sync.JOB_TYPE_PURCHASE}:
        if subscription_id:
            job_type = billing_sync.JOB_TYPE_SUBSCRIPTION
        elif purchase_id:
            job_type = billing_sync.JOB_TYPE_PURCHASE
        else:
            job_type = billing_sync.JOB_TYPE_WEBHOOK_RESYNC
    try:
        billing_config = load_billing_config()
        if not (billing_config.billing_enabled and await _group_sync_enabled(billing_group_id)):
            # A group's jobs wait unrun while its sync is off, so a job queued now would
            # repair nothing until then; Stripe retrying the event is the repair.
            logger.debug("Stripe webhook resync skipped: billing sync is off for the group")
            return False
        secret = billing_config.id_hmac_secret
        if not secret:
            # No stable dedupe key without BILLING_ID_HMAC_SECRET — skip rather than fall back to a
            # rotatable env secret or a hardcoded placeholder.
            logger.debug("Stripe webhook resync skipped: BILLING_ID_HMAC_SECRET unavailable")
            return False
        dedupe = billing_sync.sync_job_dedupe_hmac(
            provider=constants.STRIPE_PROVIDER_NAME,
            job_type=job_type,
            secret=secret,
            user_id=user_id,
            project_id=_string_field(scope or {}, "project_id"),
            billing_group_id=billing_group_id,
            customer_id=customer_id,
            subscription_id=subscription_id,
            purchase_id=purchase_id,
            reason=reason,
        )
        await _maybe_await(
            enqueue_sync_job(
                provider=constants.STRIPE_PROVIDER_NAME,
                job_type=job_type,
                job_id=f"bsync-{uuid.uuid4().hex}",
                user_id=user_id,
                project_id=_string_field(scope or {}, "project_id"),
                billing_group_id=billing_group_id,
                customer_id=customer_id,
                subscription_id=subscription_id,
                purchase_id=purchase_id,
                dedupe_key_hmac=dedupe,
                priority=3,
                source="webhook",
                sanitized_metadata={
                    "route": _WEBHOOK_PATH,
                    "event_type": event.event_type,
                    "reason": reason,
                    "billing_group_id": billing_group_id,
                },
            )
        )
        return True
    except Exception as exc:
        logger.debug("Stripe webhook resync enqueue unavailable: %s", type(exc).__name__)
        return False


def _write_failure(exc: Exception, *, family: str, fact: Mapping[str, Any]) -> _PersistResult:
    """Classify a failed fact write: refused by the database, or not possible right now."""

    if is_procedure_rejection(exc):
        logger.warning("Stripe webhook %s fact rejected by the database", family)
        return _PersistResult(_PERSIST_REJECTED, "fact_write_rejected", family, fact)
    logger.warning("Stripe webhook %s fact write failed: %s", family, type(exc).__name__)
    return _PersistResult(_PERSIST_UNAVAILABLE, "fact_write_failed", family, fact)


async def _resolve_write_target(
    event: VerifiedProviderEvent,
    *,
    scope: Mapping[str, Any] | None,
    billing_group_id: str | None,
    lookup: Mapping[str, Any],
    family: str,
) -> _WriteTarget | _PersistResult:
    """Who the event's fact belongs to, or the reason it belongs to nobody here.

    The customer is the row already stored for the event's Stripe customer, or a new one
    made from the event. Failing to store it is reported on the target, not raised: a
    purchase can be written without a customer and a subscription cannot.
    """

    if not scope:
        return _PersistResult(_PERSIST_UNATTRIBUTABLE, "event_scope_unresolved", family)
    user_id = _string_field(scope, "user_id")
    group_id = billing_group_id or _string_field(scope, "billing_group_id")
    if billing_group_id and _string_field(scope, "billing_group_id") != billing_group_id:
        return _PersistResult(_PERSIST_REJECTED, "billing_group_mismatch", family)
    if not user_id or not group_id:
        return _PersistResult(_PERSIST_UNATTRIBUTABLE, "event_scope_unresolved", family)
    customer_id = _string_field(lookup, "customer_id")
    customer_error: Exception | None = None
    if not customer_id:
        try:
            customer_id = await _upsert_customer_from_event(event=event, scope=scope, billing_group_id=group_id)
        except Exception as exc:
            customer_error = exc
            logger.debug("Stripe webhook customer upsert unavailable: %s", type(exc).__name__)
    return _WriteTarget(user_id=user_id, group_id=group_id, customer_id=customer_id, customer_error=customer_error)


async def _read_current_subscription(
    raw_subscription_id: str, *, billing_group_id: str, stripe_config: Any
) -> _SubscriptionRead:
    """Ask Stripe for the subscription's current state, off the event loop and within a deadline."""

    started_at = subscription_facts.read_started_at()
    call = functools.partial(
        read_subscription,
        billing_group_id=billing_group_id,
        subscription_id=raw_subscription_id,
        stripe_config=stripe_config,
    )
    try:
        payload = await asyncio.wait_for(
            asyncio.get_running_loop().run_in_executor(_SUBSCRIPTION_READ_EXECUTOR, call),
            timeout=constants.STRIPE_WEBHOOK_SUBSCRIPTION_READ_DEADLINE_SECONDS,
        )
    except StripeAPIError as exc:
        if exc.status_code == 404:
            return _SubscriptionRead(_READ_NOT_FOUND, started_at)
        logger.warning("Stripe webhook subscription read failed: provider status %s", exc.status_code)
        return _SubscriptionRead(_READ_UNAVAILABLE, started_at)
    except asyncio.TimeoutError:
        logger.warning(
            "Stripe webhook subscription read exceeded %s seconds",
            constants.STRIPE_WEBHOOK_SUBSCRIPTION_READ_DEADLINE_SECONDS,
        )
        return _SubscriptionRead(_READ_UNAVAILABLE, started_at)
    except Exception as exc:
        logger.warning("Stripe webhook subscription read failed: %s", type(exc).__name__)
        return _SubscriptionRead(_READ_UNAVAILABLE, started_at)
    subscription = _plain_mapping(payload)
    if _id_field(subscription.get("id")) != raw_subscription_id:
        logger.warning("Stripe webhook subscription read returned a different object")
        return _SubscriptionRead(_READ_UNAVAILABLE, started_at)
    return _SubscriptionRead(_READ_OK, started_at, subscription)


async def _persist_subscription(
    event: VerifiedProviderEvent,
    classification: BillingClassificationResult,
    *,
    scope: Mapping[str, Any] | None,
    billing_group_id: str | None,
    lookup: Mapping[str, Any] | None,
    stripe_config: Any,
) -> _PersistResult:
    """Read the subscription the event is about from Stripe and store what Stripe returns.

    Nothing the event says about the subscription's state is stored. A failure is
    returned, never raised and never hidden: the caller needs to know whether to queue a
    sync job, ask Stripe for the event again, or record it as not applicable.
    """

    family = _FAMILY_SUBSCRIPTION
    lookup = _plain_mapping(lookup)
    raw_subscription_id = _subscription_provider_id(event)
    if not raw_subscription_id:
        # A one-off invoice, or a Checkout that created no subscription.
        return _PersistResult(_PERSIST_NOT_APPLICABLE, "no_subscription_in_event", family)
    target = await _resolve_write_target(event, scope=scope, billing_group_id=billing_group_id, lookup=lookup, family=family)
    if isinstance(target, _PersistResult):
        return target
    # Only ids of rows that already exist: a sync job cannot reference a row this write did not create.
    known = {
        "subscription_id": _string_field(lookup, "subscription_id"),
        "customer_id": target.customer_id,
        "billing_group_id": target.group_id,
    }
    if not target.customer_id:
        # billing_subscriptions.customer_id is required; the resync worker can recover it.
        if target.customer_error is not None and is_procedure_rejection(target.customer_error):
            return _PersistResult(_PERSIST_REJECTED, "customer_write_rejected", family, known)
        return _PersistResult(_PERSIST_UNAVAILABLE, "customer_unavailable", family, known)
    if not getattr(stripe_config or load_stripe_config(), "webhook_subscription_read_enabled", True):
        return _PersistResult(_PERSIST_UNAVAILABLE, "subscription_read_disabled", family, known)

    read = await _read_current_subscription(raw_subscription_id, billing_group_id=target.group_id, stripe_config=stripe_config)
    if read.outcome == _READ_NOT_FOUND:
        return _PersistResult(_PERSIST_REJECTED, "subscription_not_found_at_provider", family, known)
    if read.outcome != _READ_OK:
        return _PersistResult(_PERSIST_UNAVAILABLE, "subscription_read_failed", family, known)
    try:
        written = await subscription_facts.write_subscription_fact(
            subscription=read.subscription,
            observe_subscription=observe_subscription,
            config=load_billing_config(),
            user_id=target.user_id,
            billing_group_id=target.group_id,
            customer_id=target.customer_id,
            observed_at=read.started_at,
            sync_source="webhook",
            reason=classification.reason or "subscription_changed",
            known_row=lookup,
            catalog=lookup,
            safe_metadata={"event_type": event.event_type, "classification_version": stripe_classifier.CLASSIFICATION_VERSION},
        )
    except Exception as exc:
        return _write_failure(exc, family=family, fact=known)
    if written.applied:
        # Entitlement may have transitioned — drop the cached validate results so the
        # next /auth/validate recomputes the plan promptly (best-effort, no sign-out).
        _invalidate_user_sessions(target.user_id)
    if subscription_facts.released_the_slot(written, previous_status=lookup.get("subscription_status")):
        # While this subscription held the user's place in the group, the database refused
        # any other subscription of the same user, and an event answered that way is not
        # delivered or queued again. A job that lists the customer's subscriptions stores
        # the one that is live, if there is one. Not being able to queue it changes nothing
        # about this event: its own fact is stored.
        queued = await _enqueue_resync_for_event(
            event=event,
            classification=classification,
            reason=subscription_facts.SUBSCRIPTION_ENDED_RESYNC_REASON,
            # No project and no row ids: the worker must queue the same job under the same key.
            scope={"user_id": target.user_id, "billing_group_id": target.group_id},
            persisted_fact={"billing_group_id": target.group_id},
        )
        logger.info("Stripe webhook stored an ended subscription; user resync %s", "queued" if queued else "not queued")
    return _PersistResult(
        _PERSIST_WRITTEN,
        # A read that started later is already stored; this one changed nothing.
        "facts_written" if written.applied else "stale_observation_discarded",
        family,
        {
            "job_type": billing_sync.JOB_TYPE_SUBSCRIPTION,
            "subscription_id": written.subscription_id,
            "customer_id": target.customer_id,
            "billing_group_id": target.group_id,
        },
    )


async def _persist_purchase(
    event: VerifiedProviderEvent,
    classification: BillingClassificationResult,
    *,
    scope: Mapping[str, Any] | None,
    billing_group_id: str | None,
    lookup: Mapping[str, Any] | None,
) -> _PersistResult:
    """Write the purchase fact the event carries and report what happened.

    A failed write is returned, never raised and never hidden: the caller needs to know
    whether to ask Stripe for the event again or record it as not applicable.
    """

    family = _FAMILY_PURCHASE
    metadata = _event_metadata(event.payload)
    lookup = _plain_mapping(lookup)
    target = await _resolve_write_target(event, scope=scope, billing_group_id=billing_group_id, lookup=lookup, family=family)
    if isinstance(target, _PersistResult):
        return target
    user_id, group_id, customer_id = target.user_id, target.group_id, target.customer_id
    now = datetime.now(timezone.utc).replace(microsecond=0)
    known = {"purchase_id": _string_field(lookup, "purchase_id"), "customer_id": customer_id, "billing_group_id": group_id}
    project_id = _string_field(scope, "project_id") or _string_field(lookup, "project_id")
    if not project_id:
        return _PersistResult(_PERSIST_UNATTRIBUTABLE, "purchase_project_unresolved", family, known)
    try:
        purchase_ref = (
            _string_field(metadata, "api_auth_purchase_ref", "purchase_ref")
            or _string_field(lookup, "purchase_ref")
            or f"bpur-{uuid.uuid4().hex}"
        )
        purchase_id = _string_field(lookup, "purchase_id") or f"bpe-{uuid.uuid4().hex}"
        payment_intent_evidence = _provider_ref_evidence(_payment_intent_provider_id(event), kind="payment_intent_id")
        charge_evidence = _provider_ref_evidence(_charge_provider_id(event), kind="charge_id")
        quantity = _safe_int(lookup.get("quantity"), 0) or None
        recorded = await _maybe_await(
            record_purchase_event(
                purchase_id=purchase_id,
                history_id=f"bph-{uuid.uuid4().hex}",
                user_id=user_id,
                project_id=project_id,
                billing_group_id=group_id,
                customer_id=customer_id,
                provider=constants.STRIPE_PROVIDER_NAME,
                purchase_ref=purchase_ref,
                checkout_ref=_string_field(metadata, "api_auth_checkout_ref", "checkout_ref") or _string_field(lookup, "checkout_ref"),
                status=classification.purchase_status,
                credit_product_code=_string_field(metadata, "consumer_credit_product_code", "credit_product_code")
                or _string_field(lookup, "credit_product_code"),
                quantity=quantity,
                provider_payment_intent_id_ciphertext=payment_intent_evidence["ciphertext"] if payment_intent_evidence else None,
                provider_payment_intent_id_hmac=payment_intent_evidence["hmac"] if payment_intent_evidence else None,
                provider_payment_intent_id_fingerprint=payment_intent_evidence["fingerprint"] if payment_intent_evidence else None,
                provider_charge_id_ciphertext=charge_evidence["ciphertext"] if charge_evidence else None,
                provider_charge_id_hmac=charge_evidence["hmac"] if charge_evidence else None,
                provider_charge_id_fingerprint=charge_evidence["fingerprint"] if charge_evidence else None,
                provider_ref_key_id=(charge_evidence or payment_intent_evidence or {}).get("key_id"),
                observed_at=now,
                sync_source="webhook",
                paid_at=now if classification.purchase_status == "paid" else None,
                refunded_at=now if "refund" in classification.purchase_status else None,
                disputed_at=now if "dispute" in classification.purchase_status else None,
                stale_after=None,
                reason=classification.reason,
                safe_metadata={"event_type": event.event_type, "classification_version": stripe_classifier.CLASSIFICATION_VERSION},
            )
        )
    except Exception as exc:
        return _write_failure(exc, family=family, fact=known)
    recorded_row = _plain_mapping(recorded)
    # The procedure keeps a purchase from moving backwards; a late event it set aside is still handled.
    discarded = recorded_row.get("applied") is not None and not _truthy(recorded_row.get("applied"))
    return _PersistResult(
        _PERSIST_WRITTEN,
        "stale_observation_discarded" if discarded else "facts_written",
        family,
        {
            "job_type": billing_sync.JOB_TYPE_PURCHASE,
            "purchase_id": _string_field(recorded_row, "purchase_id") or purchase_id,
            "customer_id": customer_id,
            "billing_group_id": group_id,
        },
    )


def _classification_result(value: Any, event_type: str) -> BillingClassificationResult:
    if isinstance(value, BillingClassificationResult):
        return value
    item = _plain_mapping(value)
    return BillingClassificationResult(
        provider=constants.STRIPE_PROVIDER_NAME,
        event_type=event_type,
        ignored=bool(item.get("ignored")),
        no_mutation=bool(item.get("no_mutation")),
        subscription_status=_string_field(item, "subscription_status"),
        purchase_status=_string_field(item, "purchase_status"),
        resync_required=bool(item.get("resync_required")),
        reason=_string_field(item, "reason"),
        safe_metadata=_plain_mapping(item.get("safe_metadata")),
        subscription_changed=bool(item.get("subscription_changed")),
    )


def _resolve_group_webhook_secret(billing_group_hash: str) -> tuple[str | None, str | None]:
    """Resolve a billing group's internal id + decrypted webhook secret from its hash.

    Returns (None, None) / (group_id, None) on any miss, including a group that is not
    ``active`` or has its ``webhooks_enabled`` capability off, so the caller responds with a
    neutral 503 (no enumeration of which groups exist or are configured).
    """
    try:
        group = get_billing_group_by_hash(billing_group_hash=billing_group_hash)
    except Exception:
        group = None
    item = _plain_mapping(group)
    group_id = _string_field(item, "id")
    if not group_id:
        return None, None
    if _string_field(item, "status") != "active" or not _truthy(item.get("webhooks_enabled")):
        return group_id, None
    try:
        secrets = get_stripe_account_secrets_for_group(
            billing_group_id=group_id,
            decryption_keys_by_id=load_billing_config().decryption_keys_by_id,
            billing_group_hash=billing_group_hash,
        )
    except (StripeAccountNotReadyError, Exception) as exc:
        logger.debug("Per-group webhook secret unavailable: %s", type(exc).__name__)
        return group_id, None
    return group_id, getattr(secrets, "webhook_secret", None)


def _event_type_enabled(stripe_config: Any, event_type: str) -> bool:
    """`STRIPE_ALLOWED_WEBHOOK_EVENTS` narrows the handled event types (it can never widen them)."""

    allowed = getattr(stripe_config, "allowed_webhook_events", None)
    if allowed is None:
        return True
    return str(event_type or "").strip() in set(allowed)


def _repairable_by_subscription_sync(event: VerifiedProviderEvent) -> bool:
    """Whether a sync job can stand in for this event.

    A sync job re-reads a user's subscription from Stripe. It cannot rebuild a purchase, so a
    purchase event that fails has to be delivered again.
    """

    event_type = str(event.event_type or "")
    if event_type.startswith(("customer.subscription.", "invoice.")):
        return True
    mode = str(_event_object(event.payload).get("mode") or "").strip().lower()
    return event_type == "checkout.session.completed" and mode == "subscription"


async def _finish_delivery(
    request: Request,
    event: VerifiedProviderEvent,
    delivery: Mapping[str, Any],
    *,
    ledger_status: str,
    reason: str,
    activity_event: str,
    status_code: int = 200,
    body_status: str = "accepted",
    details: Mapping[str, Any] | None = None,
) -> JSONResponse:
    """Record the outcome of an accepted delivery in the ledger, then answer Stripe."""

    await _mark_delivery(delivery, ledger_status, reason)
    await record_stripe_webhook_activity(
        ActivityType.STRIPE_WEBHOOK_RECEIVED,
        event=activity_event,
        outcome=reason,
        request=request,
        status_code=status_code,
        details={"event_type": event.event_type, **(details or {})},
    )
    if status_code >= 400:
        return _webhook_json_response(status_code=status_code, message=_GENERIC_UNAVAILABLE_MESSAGE)
    return _webhook_json_response(status_code=status_code, status=body_status)


async def _process_accepted_delivery(
    request: Request,
    event: VerifiedProviderEvent,
    delivery: Mapping[str, Any],
    *,
    scope: Mapping[str, Any] | None,
    lookup: Mapping[str, Any] | None,
    billing_group_id: str,
    stripe_config: Any,
) -> JSONResponse:
    """Handle a delivery the ledger accepted. Every path ends by recording its outcome."""

    if not _event_type_enabled(stripe_config, event.event_type):
        return await _finish_delivery(
            request, event, delivery,
            ledger_status=_DELIVERY_IGNORED, reason="event_type_disabled",
            activity_event="webhook_ignored", body_status="ignored_noop",
            details={"ignored": True, "allowed_event": False},
        )

    try:
        raw_classification = await _maybe_await(classify_stripe_event(event=event.payload))
        classification = _classification_result(raw_classification, event.event_type)
    except Exception as exc:
        logger.warning("Stripe webhook classifier failed: %s", type(exc).__name__)
        resync_enqueued = _repairable_by_subscription_sync(event) and await _enqueue_resync_for_event(
            event=event,
            classification=BillingClassificationResult(provider="stripe", event_type=event.event_type),
            reason="classifier_failed",
            scope=scope,
        )
        return await _finish_delivery(
            request, event, delivery,
            ledger_status=_DELIVERY_RESYNC_REQUIRED if resync_enqueued else _DELIVERY_FAILED,
            reason="classifier_failed",
            activity_event="webhook_resync_required" if resync_enqueued else "webhook_failed",
            status_code=200 if resync_enqueued else 500,
            details={"resync_enqueued": resync_enqueued},
        )

    if classification.ignored or classification.no_mutation:
        return await _finish_delivery(
            request, event, delivery,
            ledger_status=_DELIVERY_IGNORED,
            reason="unsupported_event" if classification.ignored else "no_mutation",
            activity_event="webhook_ignored", body_status="ignored_noop",
            details={"ignored": classification.ignored, "allowed_event": False},
        )

    group_id = billing_group_id or _string_field(scope or {}, "billing_group_id")
    if classification.subscription_changed:
        result = await _persist_subscription(
            event, classification, scope=scope, billing_group_id=group_id, lookup=lookup, stripe_config=stripe_config,
        )
    elif classification.purchase_status:
        result = await _persist_purchase(event, classification, scope=scope, billing_group_id=group_id, lookup=lookup)
    else:
        result = _PersistResult(_PERSIST_UNAVAILABLE, "no_fact_in_classification")
    details: dict[str, Any] = {
        "classification_status": classification.status,
        "allowed_event": event.event_type in constants.STRIPE_MVP_ALLOWED_WEBHOOK_EVENTS,
    }

    if result.outcome == _PERSIST_NOT_APPLICABLE:
        return await _finish_delivery(
            request, event, delivery,
            ledger_status=_DELIVERY_IGNORED, reason=result.reason,
            activity_event="webhook_ignored", body_status="ignored_noop",
            details={**details, "ignored": True},
        )

    if result.outcome == _PERSIST_WRITTEN:
        return await _finish_delivery(
            request, event, delivery,
            ledger_status=_DELIVERY_PROCESSED, reason=result.reason,
            activity_event="webhook_processed",
            details={**details, "resync_enqueued": False},
        )

    if result.outcome in {_PERSIST_UNATTRIBUTABLE, _PERSIST_REJECTED}:
        # Delivering the same event again cannot change the answer, so Stripe is not asked to
        # retry. The ledger keeps it `failed`: once the data is repaired, a manual resend is
        # processed. A subscription Stripe no longer has ends here too.
        logger.warning(
            "Stripe webhook event acknowledged without writing a fact: %s (%s)",
            result.reason, _safe_event_type(event.event_type),
        )
        return await _finish_delivery(
            request, event, delivery,
            ledger_status=_DELIVERY_FAILED, reason=result.reason,
            activity_event="webhook_failed",
            details={**details, "resync_enqueued": False},
        )

    if result.family == _FAMILY_PURCHASE:
        # No sync job can create a purchase, so Stripe must deliver the event again. A purchase
        # that already has a row also gets its own job, which repairs it before Stripe's retry.
        resync_enqueued = bool(result.fact.get("purchase_id")) and await _enqueue_resync_for_event(
            event=event, classification=classification, reason=result.reason, scope=scope, persisted_fact=result.fact,
        )
        return await _finish_delivery(
            request, event, delivery,
            ledger_status=_DELIVERY_FAILED, reason=result.reason,
            activity_event="webhook_failed", status_code=500,
            details={**details, "resync_enqueued": resync_enqueued},
        )

    # The subscription was not read or not stored. A sync job reads it again and stores
    # it; without one, Stripe has to deliver the event again.
    resync_enqueued = await _enqueue_resync_for_event(
        event=event, classification=classification, reason=result.reason, scope=scope, persisted_fact=result.fact,
    )
    if resync_enqueued:
        return await _finish_delivery(
            request, event, delivery,
            ledger_status=_DELIVERY_RESYNC_REQUIRED, reason=result.reason,
            activity_event="webhook_resync_required",
            details={**details, "resync_enqueued": True},
        )
    return await _finish_delivery(
        request, event, delivery,
        ledger_status=_DELIVERY_FAILED, reason=result.reason,
        activity_event="webhook_failed", status_code=500,
        details={**details, "resync_enqueued": False},
    )


async def _process_event(
    request: Request,
    event: VerifiedProviderEvent,
    *,
    billing_group_id: str,
    stripe_config: Any = None,
) -> JSONResponse:
    """Process a verified event within the billing group selected by the URL."""

    metadata = _event_metadata(event.payload)
    try:
        scope, lookup = await _resolve_event_scope(event, metadata, billing_group_id=billing_group_id)
    except WebhookScopeConflict:
        logger.warning("Stripe webhook rejected: billing scope conflict")
        await record_stripe_webhook_activity(
            ActivityType.STRIPE_WEBHOOK_REJECTED, event="webhook_rejected", outcome="scope_conflict",
            request=request, status_code=403, details={"event_type": event.event_type},
        )
        return _webhook_json_response(status_code=403, message=_GENERIC_REJECTED_MESSAGE)
    except Exception as exc:
        logger.warning("Stripe webhook scope lookup unavailable: %s", type(exc).__name__)
        return _webhook_json_response(status_code=503, message=_GENERIC_UNAVAILABLE_MESSAGE)
    group_id = billing_group_id

    try:
        delivery = await _record_delivery_ledger(event, billing_group_id=group_id, status="received", reason="verified")
    except DeliveryLedgerUnavailable:
        logger.warning("Stripe webhook delivery could not be recorded; answered as retryable")
        return _webhook_json_response(status_code=500, message=_GENERIC_UNAVAILABLE_MESSAGE)

    decision = _delivery_decision(delivery)
    if decision == _DECISION_IN_PROGRESS:
        # Answering 2xx here would end Stripe's retries while the first delivery can still die.
        return _webhook_json_response(status_code=503, message=_GENERIC_UNAVAILABLE_MESSAGE)
    if decision == _DECISION_DUPLICATE:
        try:
            await _maybe_await(_current_rate_limiter().check_webhook_replay(event_fingerprint=event.event_id_fingerprint, ip_address=client_ip(request)))
        except Exception:
            pass
        await record_stripe_webhook_activity(
            ActivityType.STRIPE_WEBHOOK_REPLAY_IGNORED,
            event="webhook_replay_ignored",
            outcome="duplicate",
            request=request,
            status_code=200,
            details={"event_type": event.event_type, "duplicate": True},
        )
        return _webhook_json_response(status_code=200, status="duplicate_replay_accepted")

    try:
        return await _process_accepted_delivery(
            request, event, delivery,
            scope=scope, lookup=lookup, billing_group_id=group_id, stripe_config=stripe_config,
        )
    except Exception as exc:
        logger.warning("Stripe webhook processing failed after the delivery was recorded: %s", type(exc).__name__)
        await _mark_delivery(delivery, _DELIVERY_FAILED, "processing_error")
        return _webhook_json_response(status_code=500, message=_GENERIC_UNAVAILABLE_MESSAGE)


@router.post(
    _WEBHOOK_PATH_GROUP,
    status_code=200,
    responses={
        **_WEBHOOK_RESPONSES,
        503: {
            "description": (
                "`{\"success\": false, \"message\": \"Webhook unavailable.\"}`: `BILLING_ENABLED` is off, "
                "`BILLING_ID_HMAC_SECRET` is not set, or the group is unknown, "
                "not `active`, has its `webhooks_enabled` capability off, has inactive credentials, or has no usable "
                "webhook secret. Unknown, disabled, and unconfigured groups are indistinguishable. Also returned "
                "when ownership could not be checked, and while an earlier delivery of the same event is still "
                "being processed."
            )
        },
    },
    openapi_extra=_webhook_openapi_extra(secret_label="the billing group's own stored webhook secret"),
)
async def receive_stripe_webhook_for_group(
    billing_group_hash: Annotated[
        str, Path(description="`group_hash` of the billing group whose Stripe account sends the events.")
    ],
    request: Request,
) -> JSONResponse:
    """Receive a Stripe event from one billing group's Stripe account, verified with that group's webhook secret.

    Register this URL (the group's `readiness.webhook_endpoint_path` in the admin API) as the
    webhook endpoint of the group's Stripe account.

    **Auth:** no user credentials. The `Stripe-Signature` header must be a valid Stripe
    signature over the exact raw body, made with the webhook secret stored for this group
    through the admin credentials endpoint, within the signature tolerance window. Only that
    one stored secret is tried. Repeated failures from one IP are
    rate limited.

    **Request:** the Stripe event JSON exactly as Stripe sent it. The event `api_version` must
    equal the Stripe API version this server is pinned to.

    **Group gate:** the group must be `active`, have its `webhooks_enabled` capability on, and
    have active credentials with a stored webhook secret; otherwise the delivery is answered
    `503` before its signature is checked or anything is recorded, and Stripe retries it later.

    **Processing:** resolve the user within this group, record the delivery, update
    subscription or purchase facts, and record how the delivery ended. An event that was
    already processed is acknowledged without processing it again. An event whose earlier
    delivery failed, or never finished, is processed again when Stripe retries it or it is
    resent from the Dashboard. Events without a resolvable user write no entitlement facts.

    **Subscriptions:** `customer.subscription.*`, `invoice.*` and a subscription-mode
    `checkout.session.completed` only say which subscription changed. Its state is read
    from the Stripe API and that is what gets stored, so the order events arrive in does
    not matter. An invoice or Checkout without a subscription is acknowledged as
    `ignored_noop`.

    **Failures:** when a purchase cannot be written the answer is `500` and Stripe retries.
    When a subscription cannot be read from Stripe or written, a sync job reads it again
    and the answer is `200`; if the job cannot be queued, or the group has its
    `sync_enabled` capability off, the answer is `500`. A purchase never moves backwards:
    a late `paid` event does not replace a refund or a dispute.
    \f
    The group is taken from the URL, so its own webhook signing secret is selected
    deterministically (single-attempt, constant-time verification — no trial-verify).
    """

    raw_body = await request.body()
    signature = request.headers.get(constants.STRIPE_WEBHOOK_SIGNATURE_HEADER)
    stripe_config = load_stripe_config()

    # BILLING_ENABLED is the only global switch; the group's webhooks capability is checked below.
    if not getattr(stripe_config, "billing_enabled", False):
        return _webhook_json_response(status_code=503, message=_GENERIC_UNAVAILABLE_MESSAGE)

    hmac_secret = _event_hmac_secret()
    if not hmac_secret:
        return _webhook_json_response(status_code=503, message=_GENERIC_UNAVAILABLE_MESSAGE)

    group_id, webhook_secret = _resolve_group_webhook_secret(billing_group_hash)
    if not group_id or not webhook_secret:
        return _webhook_json_response(status_code=503, message=_GENERIC_UNAVAILABLE_MESSAGE)

    try:
        event = await _maybe_await(
            build_verified_provider_event(
                raw_body=raw_body,
                signature_header=signature,
                webhook_secret=str(webhook_secret),
                event_hmac_secret=hmac_secret,
                tolerance_seconds=int(getattr(stripe_config, "webhook_signature_tolerance_seconds", 300)),
            )
        )
    except Exception:
        return await _signature_failure_response(request=request, event_type="unknown", status_code=401)

    return await _process_event(request, event, billing_group_id=group_id, stripe_config=stripe_config)


def _assert_webhook_route_hardening() -> None:
    registered_paths = {str(getattr(route, "path", "")) for route in getattr(router, "routes", [])}
    if registered_paths != {_WEBHOOK_PATH_GROUP}:
        raise RuntimeError("Stripe webhook routes are not registered on their isolated router")
    if any(path.startswith("/auth/") for path in registered_paths):
        raise RuntimeError("Stripe webhook router must not expose auth/login routes")
    for path in (_WEBHOOK_PATH_GROUP,):
        if not APIAuditLogger.is_raw_body_audit_excluded(path):
            raise RuntimeError("Stripe webhook raw body must be excluded from API audit capture")
        if APIAuditLogger.infer_auth_method_for_path(path) != "webhook":
            raise RuntimeError("Stripe webhook route must audit as webhook traffic")
        exclusion_note = APIAuditLogger.raw_body_audit_exclusion_note(path)
        if not isinstance(exclusion_note, Mapping) or "raw_body" in exclusion_note:
            raise RuntimeError("Stripe webhook audit exclusion note must not contain raw body bytes")


_assert_webhook_route_hardening()


__all__ = [
    "router",
    "capture_stripe_webhook_audit",
    "record_stripe_webhook_activity",
    "receive_stripe_webhook_for_group",
]
