"""RED integration contracts for the Stripe webhook receiver.

Trace: `.dev/sdd/changes/provider-agnostic-billing-stripe/tasks.md` task 2.7.
"""

from __future__ import annotations

import importlib
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from tests.helpers import stripe_subscriptions


ROOT = Path(__file__).resolve().parents[2]
WEBHOOK_ROOT = ROOT / "tests" / "fixtures" / "stripe" / "webhooks"
SIGNATURE_HEADERS = WEBHOOK_ROOT / "signature_headers.json"
ROUTE_MODULE = "src.routes.stripe_webhooks"
WEBHOOK_PATH = "/webhooks/stripe/test-group"

RAW_STRIPE_SENTINELS = (
    "cus_test",
    "sub_test",
    "price_test",
    "prod_test",
    "pi_test",
    "ch_test",
    "cs_test",
    "evt_test",
    "whsec_",
    "stripe_signature",
    "idempotency_key",
    "4242",
)


def _future_route_module():
    try:
        return importlib.import_module(ROUTE_MODULE)
    except ModuleNotFoundError as exc:
        if exc.name and ROUTE_MODULE.startswith(exc.name):
            pytest.fail(f"missing future route module: {ROUTE_MODULE}; Phase 7.2 must provide /webhooks/stripe", pytrace=False)
        pytest.fail(f"{ROUTE_MODULE} import failed due to missing dependency: {exc.name}", pytrace=False)

@pytest.fixture(autouse=True)
def stored_group_credentials(monkeypatch):
    from types import SimpleNamespace
    module = importlib.import_module("src.routes.stripe_webhooks")
    manifest = json.loads((WEBHOOK_ROOT / "signature_headers.json").read_text(encoding="utf-8"))
    monkeypatch.setattr(module, "get_billing_group_by_hash", lambda **_: {"id": "bg-1", "status": "active", "webhooks_enabled": True})
    monkeypatch.setattr(module, "get_stripe_account_secrets_for_group", lambda **_: SimpleNamespace(webhook_secret=manifest["fixture_secret"]))
    # Signature/response tests isolate ownership reads from an unavailable live DB.
    monkeypatch.setattr(module, "resolve_user_billing_group", lambda **_: None)
    monkeypatch.setattr(module, "resolve_event_scope", lambda **_: None)
    monkeypatch.setattr(module, "record_webhook_delivery", lambda **_: {"delivery_status": "accepted"})
    # What the Stripe API returns when the route reads a subscription.
    return stripe_subscriptions.install(monkeypatch)


@asynccontextmanager
async def _webhook_client():
    route_module = _future_route_module()
    app = FastAPI(title="Stripe Webhook RED Contract Test App")
    app.include_router(route_module.router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        yield client


def _signature_manifest() -> dict[str, Any]:
    return json.loads(SIGNATURE_HEADERS.read_text(encoding="utf-8"))


def _raw_fixture(filename: str) -> bytes:
    return (WEBHOOK_ROOT / filename).read_bytes()


def _fixture_meta(filename: str) -> dict[str, Any]:
    return _signature_manifest()["headers"][filename]


def _fresh_signature(filename: str) -> str:
    import time
    from src.Util.stripe.security import compute_stripe_webhook_signature
    if filename == "tampered_body.json":
        return _fixture_meta(filename)["stripe_signature"]
    timestamp = int(time.time())
    digest = compute_stripe_webhook_signature(raw_body=_raw_fixture(filename), timestamp=timestamp, webhook_secret=_signature_manifest()["fixture_secret"])
    return f"t={timestamp},v1={digest}"


def _headers(filename: str, *, signature: str | None = None) -> dict[str, str]:
    meta = _fixture_meta(filename)
    return {
        "Content-Type": "application/json",
        "User-Agent": "stripe-webhook-red-contract-test",
        "Stripe-Signature": signature if signature is not None else _fresh_signature(filename),
    }


def _assert_no_session_or_raw_provider_leaks(response: httpx.Response, *, context: str) -> None:
    for cookie_name in ("access_token", "refresh_token"):
        assert cookie_name not in response.cookies, f"webhook must not set local auth cookie {cookie_name}"
    body = response.text.lower()
    leaked = [sentinel for sentinel in RAW_STRIPE_SENTINELS if sentinel in body]
    assert leaked == [], f"{context}: raw Stripe/provider data leaked: {leaked}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("filename", "headers"),
    [
        ("checkout_session_completed_payment.json", {}),
        ("checkout_session_completed_payment.json", {"Stripe-Signature": "not-a-signature"}),
        ("tampered_body.json", None),
    ],
)
async def test_invalid_signature_is_rejected_before_delivery_or_mutation(monkeypatch, filename: str, headers: dict[str, str] | None):
    monkeypatch.setenv("STRIPE_WEBHOOKS_ENABLED", "true")
    monkeypatch.setenv("BILLING_ENABLED", "true")
    request_headers = {"Content-Type": "application/json", "User-Agent": "stripe-invalid-signature-test"}
    if headers is None:
        request_headers.update(_headers(filename))
    else:
        request_headers.update(headers)

    async with _webhook_client() as client:
        response = await client.post(WEBHOOK_PATH, content=_raw_fixture(filename), headers=request_headers)

    assert response.status_code in {400, 401, 403}
    _assert_no_session_or_raw_provider_leaks(response, context="invalid signature")


@pytest.mark.asyncio
async def test_valid_unsupported_event_is_accepted_as_noop_without_mutation(monkeypatch):
    monkeypatch.setenv("STRIPE_WEBHOOKS_ENABLED", "true")
    monkeypatch.setenv("BILLING_ENABLED", "true")
    async with _webhook_client() as client:
        response = await client.post(WEBHOOK_PATH, content=_raw_fixture("unsupported_customer_updated.json"), headers=_headers("unsupported_customer_updated.json"))

    assert response.status_code == 200
    assert response.json() == {"success": True, "status": "ignored_noop"}
    _assert_no_session_or_raw_provider_leaks(response, context="unsupported event")


@pytest.mark.asyncio
async def test_duplicate_webhook_replay_is_idempotent_and_does_not_repeat_side_effects(monkeypatch):
    from tests.integration.test_stripe_webhook_delivery_ledger import FakeDeliveryLedger

    monkeypatch.setenv("STRIPE_WEBHOOKS_ENABLED", "true")
    monkeypatch.setenv("BILLING_ENABLED", "true")
    route_module = _future_route_module()
    ledger = FakeDeliveryLedger()
    observed: list[dict[str, Any]] = []
    monkeypatch.setattr(route_module, "record_webhook_delivery", ledger.record)
    monkeypatch.setattr(route_module, "mark_webhook_delivery", ledger.mark)
    monkeypatch.setattr(route_module, "resolve_user_billing_group", lambda **_: {"user_id": "usr-1", "project_id": "prj-1", "billing_group_id": "bg-1"})
    monkeypatch.setattr(route_module, "upsert_customer", lambda **_: {"customer_id": "bcust-1"})
    monkeypatch.setattr(route_module, "observe_subscription", lambda **kwargs: observed.append(kwargs) or {"subscription_id": kwargs["subscription_id"]})
    monkeypatch.setattr(route_module, "_invalidate_user_sessions", lambda *_args, **_kwargs: None)
    raw = _raw_fixture("invoice_paid.json")
    headers = _headers("invoice_paid.json")
    async with _webhook_client() as client:
        first = await client.post(WEBHOOK_PATH, content=raw, headers=headers)
        replay = await client.post(WEBHOOK_PATH, content=raw, headers=headers)

    assert first.status_code == 200
    assert replay.status_code == 200
    # The first delivery is processed; the replay is recognised and short-circuited.
    assert first.json()["status"] != "duplicate_replay_accepted"
    assert replay.json() == {"success": True, "status": "duplicate_replay_accepted"}
    assert len(observed) == 1, "the replay must not write the fact again"
    assert ledger.only_row()["status"] == "replay"
    _assert_no_session_or_raw_provider_leaks(replay, context="duplicate replay")


@pytest.mark.asyncio
async def test_failed_invoice_stores_the_state_stripe_returns_with_encrypted_refs_and_no_job(monkeypatch, stored_group_credentials):
    """`invoice.payment_failed` used to be stored as `past_due`, incomplete, with a job to learn the real state."""

    monkeypatch.setenv("STRIPE_WEBHOOKS_ENABLED", "true")
    monkeypatch.setenv("BILLING_ENABLED", "true")
    monkeypatch.setenv("BILLING_SYNC_ENABLED", "true")
    route_module = _future_route_module()
    monkeypatch.setenv("BILLING_ID_HMAC_SECRET", "fixture-only-billing-hmac-key")
    monkeypatch.setenv("BILLING_PROVIDER_REF_ENCRYPTION_KEY", "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
    monkeypatch.setenv("BILLING_PROVIDER_REF_ENCRYPTION_KEY_ID", "fixture-v1")
    captured: dict[str, Any] = {"observe": {}, "jobs": []}
    # Stripe retries the payment for days: the subscription is still `active` when the first failure arrives.
    stored_group_credentials.set(stripe_subscriptions.fixture_subscription(status="active"))

    monkeypatch.setattr(route_module, "resolve_user_billing_group", lambda **_: {"user_id": "usr-1", "project_id": "prj-1", "billing_group_id": "bg-1"})
    monkeypatch.setattr(route_module, "resolve_event_scope", lambda **_: None)
    monkeypatch.setattr(route_module, "record_webhook_delivery", lambda **_: {"delivery_status": "accepted"})
    monkeypatch.setattr(route_module, "upsert_customer", lambda **_: {"customer_id": "bcust-1"})
    monkeypatch.setattr(route_module, "_invalidate_user_sessions", lambda *_args, **_kwargs: None)

    def _observe(**kwargs: Any):
        captured["observe"] = kwargs
        return {"subscription_id": kwargs["subscription_id"], "applied": 1}

    monkeypatch.setattr(route_module, "observe_subscription", _observe)
    monkeypatch.setattr(route_module, "enqueue_sync_job", lambda **kwargs: captured["jobs"].append(kwargs))

    async with _webhook_client() as client:
        response = await client.post(
            WEBHOOK_PATH,
            content=_raw_fixture("invoice_payment_failed.json"),
            headers=_headers("invoice_payment_failed.json"),
        )

    assert response.status_code == 200
    assert [read["subscription_id"] for read in stored_group_credentials.reads] == [stripe_subscriptions.FIXTURE_SUBSCRIPTION_ID]
    assert captured["observe"]["normalized_status"] == "active"
    assert captured["observe"]["is_complete"] is True and captured["observe"]["requires_resync"] is False
    assert captured["observe"]["customer_id"] == "bcust-1"
    assert captured["observe"]["provider_subscription_id_ciphertext"]
    assert captured["observe"]["provider_subscription_id_hmac"]
    assert captured["observe"]["provider_ref_key_id"]
    assert captured["jobs"] == [], "the state was read from Stripe; there is nothing left for a job to learn"
    _assert_no_session_or_raw_provider_leaks(response, context="failed invoice")


def _stale_signature(route_module, raw_body: bytes, *, age_seconds: int = 3600) -> str:
    """Sign ``raw_body`` with the configured webhook secret as a delivery captured an hour ago."""

    import time

    from src.Util.stripe.security import compute_stripe_webhook_signature

    timestamp = int(time.time()) - age_seconds
    secret = str(_signature_manifest()["fixture_secret"])
    signature = compute_stripe_webhook_signature(raw_body=raw_body, timestamp=timestamp, webhook_secret=secret)
    return f"t={timestamp},v1={signature}"


@pytest.mark.asyncio
async def test_debug_mode_alone_does_not_disable_the_signature_timestamp_check(monkeypatch):
    """A replayed delivery signed an hour ago is outside Stripe's tolerance. Timestamp tolerance applies in every process, including pytest and debug servers."""

    monkeypatch.setenv("STRIPE_WEBHOOKS_ENABLED", "true")
    monkeypatch.setenv("BILLING_ENABLED", "true")
    monkeypatch.setenv("DEBUG_MODE", "true")
    route_module = _future_route_module()
    monkeypatch.setattr(route_module, "record_webhook_delivery", lambda **_: {"delivery_status": "accepted"})
    raw = _raw_fixture("unsupported_customer_updated.json")
    headers = _headers("unsupported_customer_updated.json", signature=_stale_signature(route_module, raw))

    async with _webhook_client() as client:
        under_pytest = await client.post(WEBHOOK_PATH, content=raw, headers=headers)
        monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
        debug_server = await client.post(WEBHOOK_PATH, content=raw, headers=headers)

    assert under_pytest.status_code == 401, "stale signatures must fail inside test processes too"
    assert debug_server.status_code == 401, "a stale signature must be rejected when only DEBUG_MODE is set"
    _assert_no_session_or_raw_provider_leaks(debug_server, context="stale signature under DEBUG_MODE")
