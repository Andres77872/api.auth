"""A Stripe plan transition refreshes the cached plan without signing the user out.

Runs the real subscription write path of the webhook route; only the customer upsert,
the Stripe read, the subscription procedure and Redis are stubbed.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import fakeredis
import pytest

from src.Util.billing.provider import BillingClassificationResult, VerifiedProviderEvent
from src.Util.cache_manager import cache_manager
from src.routes import stripe_webhooks
from tests.helpers import stripe_subscriptions


def _seed(fake, key, payload):
    fake.set(key, json.dumps(payload))


async def _plan_event_for_user_1(monkeypatch, *, applied: int):
    """Process one subscription event of user `u-1`; returns the fake Redis and the rows written."""

    fake = fakeredis.FakeStrictRedis()
    monkeypatch.setattr(cache_manager, "redis", fake)
    _seed(fake, "session:jti-own", {"user_id": "u-1"})
    _seed(fake, "session_full:jti-own", {"user_id": "u-1"})
    _seed(fake, "session:jti-other", {"user_id": "u-2"})
    _seed(fake, "session_full:jti-other", {"user_id": "u-2"})

    observed: list[dict] = []

    async def _upsert_customer(**_kwargs):
        return "bcust-1"

    def _observe(**kwargs):
        observed.append(kwargs)
        return {"subscription_id": kwargs["subscription_id"], "applied": applied}

    monkeypatch.setattr(stripe_webhooks, "_upsert_customer_from_event", _upsert_customer)
    monkeypatch.setattr(stripe_webhooks, "observe_subscription", _observe)
    stripe_subscriptions.install(monkeypatch)

    event = VerifiedProviderEvent(
        provider="stripe",
        event_type="customer.subscription.updated",
        event_id_hmac=b"evt-hmac",
        event_id_fingerprint="evt-fp",
        raw_body_sha256=b"\x00" * 32,
        payload={"data": {"object": {"id": stripe_subscriptions.FIXTURE_SUBSCRIPTION_ID, "object": "subscription", "metadata": {}}}},
    )
    classification = BillingClassificationResult(provider="stripe", event_type=event.event_type, subscription_changed=True)

    result = await stripe_webhooks._persist_subscription(
        event,
        classification,
        scope={"user_id": "u-1", "billing_group_id": "bg-1"},
        billing_group_id="bg-1",
        lookup=None,
        stripe_config=SimpleNamespace(webhook_subscription_read_enabled=True),
    )
    return fake, observed, result


@pytest.mark.asyncio
async def test_plan_transition_keeps_access_sessions_and_drops_cached_validation(monkeypatch):
    fake, observed, result = await _plan_event_for_user_1(monkeypatch, applied=1)

    assert result.reason == "facts_written"
    assert [row["normalized_status"] for row in observed] == ["active"]
    assert fake.exists("session:jti-own")  # still signed in
    assert not fake.exists("session_full:jti-own")  # plan recomputed on the next validate
    assert fake.exists("session:jti-other") and fake.exists("session_full:jti-other")


@pytest.mark.asyncio
async def test_read_that_changed_nothing_keeps_the_cached_validation(monkeypatch):
    """A read older than the stored one is discarded by the database: the plan did not change."""

    fake, _observed, result = await _plan_event_for_user_1(monkeypatch, applied=0)

    assert result.reason == "stale_observation_discarded"
    assert fake.exists("session:jti-own") and fake.exists("session_full:jti-own")
