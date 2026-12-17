"""Unit contracts for Stripe event classification and status normalization.

A purchase event maps to a purchase status. A subscription event maps to none: Stripe does
not deliver events in order, so the event only announces a change and the status comes
from the Subscription object read from the API (`classify_subscription_object`).

Trace: `.dev/sdd/changes/provider-agnostic-billing-stripe/tasks.md` task 2.5.
"""

from __future__ import annotations

import copy
import importlib
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
WEBHOOK_ROOT = ROOT / "tests" / "fixtures" / "stripe" / "webhooks"
CLASSIFIER_MODULE = "src.Util.stripe.classifier"

SUBSCRIPTION_STATUSES = {"free", "pending", "incomplete", "trialing", "active", "past_due", "unpaid", "paused", "canceled", "former", "stale", "unknown"}
PURCHASE_STATUSES = {"pending", "paid", "refunded", "partially_refunded", "disputed", "dispute_won", "dispute_lost", "stale", "unknown"}


def _future_classifier_module() -> ModuleType:
    try:
        return importlib.import_module(CLASSIFIER_MODULE)
    except ModuleNotFoundError as exc:
        if exc.name and CLASSIFIER_MODULE.startswith(exc.name):
            pytest.fail(f"missing implementation module: {CLASSIFIER_MODULE}; Phase 6.9 must classify approved Stripe events", pytrace=False)
        pytest.fail(f"{CLASSIFIER_MODULE} import failed due to missing dependency: {exc.name}", pytrace=False)


def _event(filename: str) -> dict[str, Any]:
    return json.loads((WEBHOOK_ROOT / filename).read_text(encoding="utf-8"))


def _classify(module: ModuleType, event: dict[str, Any]) -> Any:
    last_error: TypeError | None = None
    for name in ("classify_stripe_event",):
        func = getattr(module, name, None)
        if not callable(func):
            continue
        for kwargs in ({"event": event}, {"stripe_event": event}, {"payload": event}):
            try:
                return func(**kwargs)
            except TypeError as exc:
                last_error = exc
                continue
    detail = f"; last TypeError: {last_error}" if last_error else ""
    pytest.fail(f"expected Stripe classifier callable{detail}", pytrace=False)


def _status(result: Any, *names: str) -> str | None:
    if isinstance(result, dict):
        for name in names:
            if name in result:
                return result[name]
            if isinstance(result.get("billing"), dict) and name in result["billing"]:
                return result["billing"][name]
            if isinstance(result.get("purchase"), dict) and name in result["purchase"]:
                return result["purchase"][name]
    for name in names:
        if hasattr(result, name):
            return getattr(result, name)
        child = getattr(result, "billing", None) or getattr(result, "purchase", None)
        if child is not None and hasattr(child, name):
            return getattr(child, name)
    return None


def _subscription_object(**changes: Any) -> dict[str, Any]:
    """The fixture Subscription as the Stripe API returns it, with top-level fields replaced."""

    subscription = copy.deepcopy(_event("customer_subscription_updated.json")["data"]["object"])
    subscription.update(changes)
    return subscription


@pytest.mark.parametrize(
    ("filename", "expected_reason"),
    [
        ("checkout_session_completed_subscription.json", "checkout_subscription_completed"),
        ("customer_subscription_created.json", "subscription_created"),
        ("customer_subscription_updated.json", "subscription_updated"),
        ("customer_subscription_deleted.json", "subscription_deleted"),
        ("invoice_paid.json", "invoice_paid"),
        ("invoice_payment_failed.json", "invoice_payment_failed"),
    ],
)
def test_subscription_events_announce_a_change_and_carry_no_status(filename: str, expected_reason: str):
    """`invoice.paid` used to mean `active`; it arrives for canceled and trialing subscriptions too."""

    module = _future_classifier_module()
    result = _classify(module, _event(filename))

    assert result.subscription_changed is True
    assert result.subscription_status is None and result.purchase_status is None and result.status is None
    assert result.resync_required is False
    assert not result.ignored and not result.no_mutation
    assert result.reason == expected_reason
    # Nothing of the event's own view of the subscription is carried along.
    assert set(result.safe_metadata) == {"classification_version"}


@pytest.mark.parametrize(
    ("stripe_status", "expected_status"),
    [
        ("incomplete", "incomplete"),
        ("incomplete_expired", "canceled"),
        ("trialing", "trialing"),
        ("active", "active"),
        ("past_due", "past_due"),
        ("unpaid", "unpaid"),
        ("paused", "paused"),
        ("canceled", "canceled"),
        ("a_status_stripe_adds_later", "unknown"),
    ],
)
def test_subscription_read_from_the_api_normalizes_to_subscription_vocabulary(stripe_status: str, expected_status: str):
    module = _future_classifier_module()
    result = module.classify_subscription_object(_subscription_object(status=stripe_status))

    assert result.subscription_status == expected_status
    assert result.subscription_status in SUBSCRIPTION_STATUSES
    assert result.subscription_changed is False


def test_subscription_read_keeps_cancel_at_period_end_and_trial_end():
    module = _future_classifier_module()
    result = module.classify_subscription_object(
        _subscription_object(status="trialing", cancel_at_period_end=True, trial_end=1893542400)
    )

    assert result.safe_metadata["cancel_at_period_end"] is True
    assert result.safe_metadata["trial_end"] == "2030-01-02T00:00:00+00:00"


@pytest.mark.parametrize("mode", ["setup", "", "something_new"])
def test_checkout_completed_in_a_mode_without_purchase_or_subscription_writes_nothing(mode: str):
    """It used to be stored as an `unknown` subscription for the user."""

    module = _future_classifier_module()
    event = copy.deepcopy(_event("checkout_session_completed_subscription.json"))
    event["data"]["object"]["mode"] = mode

    result = _classify(module, event)

    assert result.no_mutation is True
    assert result.subscription_changed is False and result.status is None


@pytest.mark.parametrize(
    ("filename", "expected_status"),
    [
        ("checkout_session_completed_payment.json", "paid"),
        ("charge_refunded.json", "refunded"),
        ("charge_dispute_created.json", "disputed"),
        ("charge_dispute_closed.json", "dispute_won"),
    ],
)
def test_approved_purchase_events_normalize_to_purchase_vocabulary(filename: str, expected_status: str):
    module = _future_classifier_module()
    result = _classify(module, _event(filename))
    status = _status(result, "purchase_status", "status")
    assert status == expected_status
    assert status in PURCHASE_STATUSES


def test_partial_refund_normalizes_to_partially_refunded_without_credit_ledger_side_effect():
    module = _future_classifier_module()
    event = _event("charge_refunded.json")
    event = copy.deepcopy(event)
    event["data"]["object"]["amount_refunded"] = 200
    event["data"]["object"]["refunded"] = False

    result = _classify(module, event)
    status = _status(result, "purchase_status", "status")
    serialized = json.dumps(result, default=str).lower()
    assert status == "partially_refunded"
    assert "credit_ledger" not in serialized
    assert "delta_credits" not in serialized


def test_valid_unsupported_event_is_ignored_noop_without_mutation():
    module = _future_classifier_module()
    result = _classify(module, _event("unsupported_customer_updated.json"))
    assert result.ignored is True
    assert result.no_mutation is True


def test_label_or_price_evidence_mismatch_fails_closed_to_unknown():
    module = _future_classifier_module()
    subscription = _subscription_object()
    subscription["metadata"]["plan_code"] = "magic_worlds_plus"
    subscription["items"]["data"][0]["price"]["lookup_key"] = "different_product_evidence"

    result = module.classify_subscription_object(subscription)

    assert result.subscription_status == "unknown"
    assert result.resync_required is True


def test_subscription_period_end_is_read_from_items_on_the_pinned_api_version():
    """Since Stripe API 2025-03-31 `current_period_end` lives on subscription items, not the subscription."""

    module = _future_classifier_module()
    subscription = _subscription_object()
    assert "current_period_end" not in subscription

    result = module.classify_subscription_object(subscription)

    assert result.safe_metadata["current_period_end"] == "2030-02-01T00:00:00+00:00"


def test_checkout_consumer_label_is_not_compared_with_an_unrelated_lookup_key():
    """Checkout copies `consumer_plan_code` onto the subscription; an admin lookup key need not contain it."""

    module = _future_classifier_module()
    subscription = _subscription_object()
    assert subscription["metadata"]["consumer_plan_code"] == "magic_worlds_plus"
    subscription["items"]["data"][0]["price"]["lookup_key"] = "mwp_monthly_2026"

    result = module.classify_subscription_object(subscription)

    assert result.subscription_status == "active"
    assert result.resync_required is False


@pytest.mark.parametrize(
    ("charge", "expected"),
    [
        ({"status": "succeeded", "paid": True, "amount": 500, "amount_refunded": 0}, "paid"),
        ({"status": "succeeded", "paid": True, "amount": 500, "amount_refunded": 200}, "partially_refunded"),
        ({"status": "succeeded", "paid": True, "amount": 500, "amount_refunded": 500, "refunded": True}, "refunded"),
        ({"status": "succeeded", "paid": True, "amount": 500, "disputed": True}, "disputed"),
        ({"status": "pending", "paid": False, "amount": 500}, "pending"),
        ({"status": "failed", "paid": False, "amount": 500}, "unknown"),
    ],
)
def test_charge_read_from_the_api_maps_to_purchase_vocabulary(charge: dict[str, Any], expected: str):
    module = _future_classifier_module()
    assert module.purchase_status_from_charge(charge) == expected


@pytest.mark.parametrize(
    ("status", "expected"),
    [("succeeded", "paid"), ("processing", "pending"), ("requires_payment_method", "pending"), ("canceled", "unknown")],
)
def test_payment_intent_read_from_the_api_maps_to_purchase_vocabulary(status: str, expected: str):
    module = _future_classifier_module()
    assert module.purchase_status_from_payment_intent({"status": status}) == expected
