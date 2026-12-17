"""Store a Stripe subscription read from the API as normalized billing facts.

The webhook and the sync worker both write through `write_subscription_fact`, so one
Stripe object always produces the same row whichever of them read it. The status comes
from the object Stripe returned, never from the event that announced a change: Stripe
does not deliver events in order.

No raw Stripe id leaves this module: the subscription id is stored encrypted and as an
HMAC, and nothing here logs or returns it.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import logging
import random
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from src.Util import auth_constants as constants
from src.Util.billing.security import provider_ref_evidence
from src.Util.billing.status import SUBSCRIPTION_STATUSES_HOLDING_THE_SLOT
from src.Util.db_error_wrapper import is_deadlock
from src.Util.stripe import classifier as stripe_classifier

logger = logging.getLogger(__name__)

# Reason stored on the user-level sync job queued when a stored subscription ends. While
# that subscription held the user's place in the billing group, the database refused any
# other subscription of the same user there, and no event of that other subscription
# stores it later on its own. The job lists the customer's subscriptions at Stripe and
# stores the live one.
SUBSCRIPTION_ENDED_RESYNC_REASON = "subscription_ended"


@dataclass(frozen=True)
class SubscriptionFactWrite:
    """What happened to one subscription read."""

    subscription_id: str | None  # local row id
    applied: bool  # False when a read that started later was already stored
    status: str  # normalized status the Stripe object maps to


def released_the_slot(written: SubscriptionFactWrite, *, previous_status: Any) -> bool:
    """Whether this write ended a subscription that was holding the user's place.

    `previous_status` is the status the row had before the write. A subscription that is
    first stored already ended never held the place, and a write that changed nothing
    released nothing.
    """

    if not written.applied:
        return False
    previous = str(previous_status or "").strip().lower()
    return (
        previous in SUBSCRIPTION_STATUSES_HOLDING_THE_SLOT
        and written.status not in SUBSCRIPTION_STATUSES_HOLDING_THE_SLOT
    )


def read_started_at() -> datetime:
    """The time to take just before asking Stripe for a subscription.

    It is stored as the row's `last_synced_at` and orders concurrent reads: the database
    discards a read that started before the one it already holds. Whole seconds, the
    precision of that column.
    """

    return datetime.now(timezone.utc).replace(microsecond=0)


def stripe_id(value: Any) -> str | None:
    """A Stripe reference field is an id string, or the expanded object carrying `id`."""

    if isinstance(value, Mapping):
        value = value.get("id")
    text = str(value or "").strip()
    return text or None


def first_price_id(subscription: Mapping[str, Any]) -> str | None:
    items = subscription.get("items")
    data = items.get("data") if isinstance(items, Mapping) else None
    if isinstance(data, list) and data and isinstance(data[0], Mapping):
        return stripe_id(data[0].get("price"))
    return None


def _text(source: Any, *names: str) -> str | None:
    if not isinstance(source, Mapping):
        return None
    for name in names:
        value = source.get(name)
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return None


def _usable_label(value: Any) -> str | None:
    """A stored plan label, unless it is the `free` placeholder of a row without a plan."""

    text = str(value or "").strip()
    return None if not text or text.lower() == "free" else text


def _datetime_from_iso(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(microsecond=0)


def _payload_hash(payload: Mapping[str, Any]) -> bytes:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).digest()


def _applied(row: Any) -> bool:
    """`applied` of the procedure's result; a result without it comes from a write."""

    value = row.get("applied") if isinstance(row, Mapping) else None
    if value is None:
        return True
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


async def _write_once_past_deadlocks(observe_subscription: Callable[..., Any], fact: Mapping[str, Any]) -> Any:
    """Call the write; when MySQL picks it to break a deadlock, wait a moment and call it again.

    The transaction that lost was rolled back whole, so repeating it writes nothing twice.
    """

    attempts = constants.BILLING_SUBSCRIPTION_WRITE_MAX_ATTEMPTS
    for attempt in range(1, attempts + 1):
        try:
            row = observe_subscription(**fact)
            if inspect.isawaitable(row):
                row = await row
            return row
        except Exception as exc:
            if attempt == attempts or not is_deadlock(exc):
                raise
            logger.info("Subscription write lost a deadlock; attempt %s of %s", attempt, attempts)
            await asyncio.sleep(
                constants.BILLING_SUBSCRIPTION_WRITE_RETRY_DELAY_SECONDS * attempt * (1 + random.random())
            )


async def write_subscription_fact(
    *,
    subscription: Mapping[str, Any],
    observe_subscription: Callable[..., Any],
    config: Any,
    user_id: str,
    billing_group_id: str,
    customer_id: str,
    observed_at: datetime,
    sync_source: str,
    reason: str,
    known_row: Mapping[str, Any] | None = None,
    catalog: Mapping[str, Any] | None = None,
    safe_metadata: Mapping[str, Any] | None = None,
) -> SubscriptionFactWrite:
    """Write `subscription`, an object Stripe returned, for a user already resolved.

    `observed_at` is when the read started (`read_started_at`). `known_row` is the local
    row of this subscription when one exists: its id, ref and plan labels. `catalog` holds
    the `catalog_*` labels of the subscription's price. Plan labels come from the
    subscription's own metadata first, then the known row, then the catalog.

    A failed write raises what `observe_subscription` raised. A read older than the one
    already stored is not an error: it returns `applied=False` and changes nothing.

    A write MySQL rolled back to break a deadlock with another write is run again, with
    the same row ids, before it counts as failed.
    """

    known = known_row or {}
    labels = catalog or {}
    metadata = subscription.get("metadata") if isinstance(subscription.get("metadata"), Mapping) else {}
    classification = stripe_classifier.classify_subscription_object(subscription)
    facts = classification.safe_metadata if isinstance(classification.safe_metadata, Mapping) else {}
    status = classification.subscription_status or "unknown"
    evidence = provider_ref_evidence(
        stripe_id(subscription.get("id")), kind="subscription_id", config=config, provider=constants.STRIPE_PROVIDER_NAME
    )
    subscription_id = _text(known, "subscription_id") or f"bsubrow-{uuid.uuid4().hex[:24]}"

    fact = dict(
        snapshot_id=f"bss-{uuid.uuid4().hex}",
        history_id=f"beh-{uuid.uuid4().hex}",
        current_id=f"bec-{uuid.uuid4().hex}",
        subscription_id=subscription_id,
        customer_id=customer_id,
        user_id=user_id,
        billing_group_id=billing_group_id,
        provider=constants.STRIPE_PROVIDER_NAME,
        subscription_ref=_text(known, "subscription_ref")
        or _text(metadata, "api_auth_subscription_ref", "subscription_ref")
        or f"bsub-{uuid.uuid4().hex}",
        provider_subscription_id_ciphertext=evidence["ciphertext"] if evidence else None,
        provider_subscription_id_hmac=evidence["hmac"] if evidence else None,
        provider_subscription_id_fingerprint=evidence["fingerprint"] if evidence else None,
        provider_ref_key_id=evidence["key_id"] if evidence else None,
        observed_at=observed_at,
        sync_source=sync_source,
        normalized_status=status,
        plan_code=_text(metadata, "consumer_plan_code", "plan_code")
        or _usable_label(known.get("plan_code"))
        or _usable_label(labels.get("catalog_plan_code")),
        tier_code=_text(metadata, "consumer_tier_code", "tier_code")
        or _text(known, "tier_code")
        or _text(labels, "catalog_tier_code"),
        tier_name=_text(metadata, "consumer_tier_name", "tier_name")
        or _text(known, "tier_name")
        or _text(labels, "catalog_tier_name"),
        cancel_at_period_end=bool(facts.get("cancel_at_period_end")),
        current_period_end=_datetime_from_iso(facts.get("current_period_end")),
        trial_end=_datetime_from_iso(facts.get("trial_end")),
        payload_hash=_payload_hash(subscription),
        is_complete=not classification.resync_required,
        requires_resync=classification.resync_required,
        stale_after=None,
        reason=reason,
        safe_metadata=dict(safe_metadata or {}),
    )
    row = await _write_once_past_deadlocks(observe_subscription, fact)
    return SubscriptionFactWrite(
        subscription_id=_text(row, "subscription_id") or subscription_id,
        applied=_applied(row),
        status=status,
    )


__all__ = [
    "SUBSCRIPTION_ENDED_RESYNC_REASON",
    "SubscriptionFactWrite",
    "first_price_id",
    "read_started_at",
    "released_the_slot",
    "stripe_id",
    "write_subscription_fact",
]
