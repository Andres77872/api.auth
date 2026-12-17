"""Stand-in for the Stripe API read the webhook makes for every subscription event.

The webhook stores what Stripe returns for a subscription, not what the event says. Tests
of the route install this double and decide what "Stripe" holds; nothing here talks to
Stripe. Reads run on the route's reader threads, so every call records its thread.
"""
from __future__ import annotations

import copy
import importlib
import json
import threading
from pathlib import Path
from typing import Any

from src.Util.stripe.client import StripeAPIError


WEBHOOK_ROOT = Path(__file__).resolve().parents[1] / "fixtures" / "stripe" / "webhooks"
FIXTURE_SUBSCRIPTION_ID = "sub_test_fixture_magic_worlds_001"


def fixture_subscription(**changes: Any) -> dict[str, Any]:
    """The Subscription object of the fixture set, as the Stripe API would return it.

    `changes` replace top-level fields, for example `status="canceled"`.
    """

    event = json.loads((WEBHOOK_ROOT / "customer_subscription_updated.json").read_text(encoding="utf-8"))
    subscription = copy.deepcopy(event["data"]["object"])
    subscription.update(changes)
    return subscription


class FakeStripeSubscriptions:
    """The subscriptions "Stripe" holds, read the way `read_subscription` is called."""

    def __init__(self, *subscriptions: dict[str, Any]) -> None:
        self.objects: dict[str, dict[str, Any]] = {}
        self.reads: list[dict[str, Any]] = []
        self.fail: Exception | None = None
        self._lock = threading.Lock()
        for subscription in subscriptions:
            self.set(subscription)

    def set(self, subscription: dict[str, Any]) -> dict[str, Any]:
        """Make this what Stripe returns for the subscription's id from now on."""

        self.objects[str(subscription["id"])] = copy.deepcopy(subscription)
        return subscription

    def clear(self) -> None:
        """Stripe no longer has any subscription: every read answers 404."""

        self.objects.clear()

    def read(self, *, billing_group_id: str, subscription_id: str, stripe_config: Any = None) -> dict[str, Any]:
        with self._lock:
            self.reads.append(
                {
                    "billing_group_id": billing_group_id,
                    "subscription_id": subscription_id,
                    "thread": threading.current_thread().name,
                }
            )
            if self.fail is not None:
                raise self.fail
            if subscription_id not in self.objects:
                raise StripeAPIError(status_code=404, code="resource_missing")
            return copy.deepcopy(self.objects[subscription_id])


def install(monkeypatch, *subscriptions: dict[str, Any]) -> FakeStripeSubscriptions:
    """Point the webhook route's Stripe read at a `FakeStripeSubscriptions`.

    With no subscription given, Stripe holds the fixture subscription, `active`.
    """

    stripe = FakeStripeSubscriptions(*(subscriptions or (fixture_subscription(),)))
    monkeypatch.setattr(importlib.import_module("src.routes.stripe_webhooks"), "read_subscription", stripe.read)
    return stripe


def provider_unavailable() -> StripeAPIError:
    """What the Stripe client raises when the API answers 5xx."""

    return StripeAPIError(status_code=503)
