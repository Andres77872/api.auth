"""Contract test for the path-scoped Stripe webhook route (group-keyed observe).

Verifies that `POST /webhooks/stripe/{billing_group_hash}` selects the group's own webhook
secret deterministically and threads the URL-resolved billing_group_id into the entitlement
write only after verifying agreement with metadata and stored ownership.
"""

from __future__ import annotations

import importlib
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from src.Util.billing.provider import BillingClassificationResult, VerifiedProviderEvent
from tests.helpers import stripe_subscriptions


ROUTE_MODULE = "src.routes.stripe_webhooks"
GROUP_HASH = "BG_HASH_URL"
GROUP_PATH = f"/webhooks/stripe/{GROUP_HASH}"


@asynccontextmanager
async def _client():
    module = importlib.import_module(ROUTE_MODULE)
    app = FastAPI(title="Stripe webhook group route test")
    app.include_router(module.router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        yield client


def _event() -> VerifiedProviderEvent:
    return VerifiedProviderEvent(
        provider="stripe",
        event_type="customer.subscription.updated",
        event_id_hmac=b"1" * 32,
        event_id_fingerprint="aaaaaaaaaaaa",
        raw_body_sha256=b"2" * 32,
        received_at=datetime.now(timezone.utc).replace(microsecond=0),
        payload={
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_test_group_route_1",
                    "object": "subscription",
                    "customer": "cus_test_group_route_1",
                    "metadata": {
                        "user_hash": "usrh_x",
                        "project_hash": "prjh_x",
                        "plan_code": "plus",
                        "tier_code": "plus",
                        "subscription_ref": "bsub-x",
                    }
                }
            },
        },
    )


@pytest.mark.asyncio
async def test_path_scoped_webhook_threads_url_group_into_observe(monkeypatch):
    monkeypatch.setenv("STRIPE_WEBHOOKS_ENABLED", "true")
    monkeypatch.setenv("BILLING_ENABLED", "true")
    module = importlib.import_module(ROUTE_MODULE)

    captured: dict[str, Any] = {}

    monkeypatch.setattr(
        module, "get_billing_group_by_hash", lambda **_: {"id": "bg-url-1", "status": "active", "webhooks_enabled": 1}
    )
    monkeypatch.setattr(
        module,
        "get_stripe_account_secrets_for_group",
        lambda **_: SimpleNamespace(webhook_secret="whsec_group_secret"),
    )
    monkeypatch.setattr(module, "build_verified_provider_event", lambda **_: _event())
    monkeypatch.setattr(
        module,
        "classify_stripe_event",
        lambda **_: BillingClassificationResult(
            provider="stripe", event_type="customer.subscription.updated", subscription_changed=True, reason="ok"
        ),
    )
    stripe = stripe_subscriptions.install(
        monkeypatch,
        {**_event().payload["data"]["object"], "status": "active", "items": {"data": []}},
    )
    # Matching metadata is required; the URL remains the authenticated authority.
    monkeypatch.setattr(
        module,
        "resolve_user_billing_group",
        lambda **_: {"user_id": "usr-1", "project_id": "prj-1", "billing_group_id": "bg-url-1"},
    )
    monkeypatch.setattr(module, "record_webhook_delivery", lambda **_: {"delivery_status": "accepted"})
    monkeypatch.setattr(module, "resolve_event_scope", lambda **_: None)
    # billing_subscriptions.customer_id is required: the event's Stripe customer is upserted first.
    monkeypatch.setattr(module, "upsert_customer", lambda **_: {"customer_id": "bcustrow-1"})

    def _capture_observe(**kwargs: Any):
        captured.update(kwargs)
        return {"status": "active"}

    monkeypatch.setattr(module, "observe_subscription", _capture_observe)
    monkeypatch.setattr(module, "_invalidate_user_sessions", lambda *_a, **_k: None)

    async with _client() as client:
        resp = await client.post(GROUP_PATH, content=b"{}", headers={"Stripe-Signature": "sig", "User-Agent": "t"})

    assert resp.status_code == 200
    # The subscription is read with the Stripe account of the group in the URL.
    assert [(read["billing_group_id"], read["subscription_id"]) for read in stripe.reads] == [("bg-url-1", "sub_test_group_route_1")]
    assert captured.get("normalized_status") == "active"
    assert captured.get("billing_group_id") == "bg-url-1", captured
    assert captured.get("user_id") == "usr-1"
    assert captured.get("customer_id") == "bcustrow-1"
    # never carries a project_id on the group-scoped subscription write
    assert "project_id" not in captured


@pytest.mark.asyncio
async def test_path_scoped_webhook_503_when_group_not_ready(monkeypatch):
    monkeypatch.setenv("STRIPE_WEBHOOKS_ENABLED", "true")
    monkeypatch.setenv("BILLING_ENABLED", "true")
    module = importlib.import_module(ROUTE_MODULE)
    monkeypatch.setattr(module, "get_billing_group_by_hash", lambda **_: None)

    async with _client() as client:
        resp = await client.post(GROUP_PATH, content=b"{}", headers={"Stripe-Signature": "sig", "User-Agent": "t"})

    assert resp.status_code == 503


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "group_row",
    [
        pytest.param({"id": "bg-url-1", "status": "active", "webhooks_enabled": False}, id="webhooks-capability-off"),
        pytest.param({"id": "bg-url-1", "status": "suspended", "webhooks_enabled": True}, id="group-suspended"),
        pytest.param({"id": "bg-url-1", "status": "archived", "webhooks_enabled": True}, id="group-archived"),
    ],
)
async def test_path_scoped_webhook_503_when_group_webhooks_are_off(monkeypatch, group_row):
    """The group's own ``webhooks_enabled`` flag and ``status`` gate its endpoint, not only the global flags."""

    monkeypatch.setenv("STRIPE_WEBHOOKS_ENABLED", "true")
    monkeypatch.setenv("BILLING_ENABLED", "true")
    module = importlib.import_module(ROUTE_MODULE)
    processed: list[Any] = []

    monkeypatch.setattr(module, "get_billing_group_by_hash", lambda **_: dict(group_row))
    monkeypatch.setattr(
        module,
        "get_stripe_account_secrets_for_group",
        lambda **_: SimpleNamespace(webhook_secret="whsec_group_secret"),
    )
    monkeypatch.setattr(module, "build_verified_provider_event", lambda **_: _event())
    monkeypatch.setattr(module, "record_webhook_delivery", lambda **kwargs: processed.append(kwargs) or {"delivery_status": "accepted"})

    async with _client() as client:
        resp = await client.post(GROUP_PATH, content=b"{}", headers={"Stripe-Signature": "sig", "User-Agent": "t"})

    assert resp.status_code == 503
    assert resp.json() == {"success": False, "message": "Webhook unavailable."}
    assert processed == [], "a disabled group's deliveries must not be recorded or processed"
