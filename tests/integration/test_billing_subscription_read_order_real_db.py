"""Which read of a subscription is kept when two are stored out of order, on disposable MySQL.

The webhook and the sync worker both read a subscription from Stripe and store it. A read
that started earlier can finish later: without a rule, the older answer would overwrite
the newer one. `sp_billing_subscription_observe` compares the time the read started with
`last_synced_at` of the stored row, discards an older read, and reports `applied`.

The rule lives in SQL and depends on row locks, so doubles cannot prove it. Neither can
they show what two writes running at once do. Two first writes of a new subscription
still deadlock, MySQL rolls one of them back, and the shared writer has to run it again.
Writes of stored rows no longer deadlock: `test_billing_concurrent_writes_real_db.py`
covers those without the retry.
"""
from __future__ import annotations

import asyncio
import json
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

from src.Util.billing.config import load_billing_config
from src.Util.db import db_billing
from src.Util.stripe import subscription_facts
from tests.helpers import stripe_subscriptions
from tests.integration.test_billing_real_db import _real_db
from tests.integration.test_billing_scope_real_db import _customer, _id, _subscription, scopes  # noqa: F401  (scopes is a fixture)

pytestmark = pytest.mark.real_db

T0 = datetime(2030, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
PERIOD_1 = datetime(2030, 2, 1, tzinfo=timezone.utc)
PERIOD_2 = datetime(2030, 3, 1, tzinfo=timezone.utc)
_SAME_SUBSCRIPTION = (
    "subscription_id",
    "subscription_ref",
    "provider_subscription_id_hmac",
    "provider_subscription_id_ciphertext",
    "provider_subscription_id_fingerprint",
    "provider_ref_key_id",
)


def _seconds(count: int) -> datetime:
    return T0 + timedelta(seconds=count)


def _naive(moment: datetime) -> datetime:
    """As MySQL returns a DATETIME: UTC wall clock without a zone."""

    return moment.replace(tzinfo=None)


def _stripe_ref() -> dict:
    digest = secrets.token_bytes(32)
    return dict(provider_subscription_id_hmac=digest, provider_subscription_id_ciphertext=b"encrypted-test-ref",
                provider_subscription_id_fingerprint=digest.hex()[:12], provider_ref_key_id="test-key")


def _again(stored: dict, *, same=_SAME_SUBSCRIPTION, **changes) -> dict:
    """Another read of the subscription `stored`: its row and Stripe id, a new payload."""

    return {**{key: stored[key] for key in same}, "payload_hash": secrets.token_bytes(32), **changes}


def _state(conn, scope, subscription_id) -> dict:
    """Everything a write to this subscription can change."""

    conn.rollback()  # leave any open snapshot so rows another connection committed are visible
    with conn.cursor() as cur:
        cur.execute(
            """SELECT status, plan_code, tier_code, cancel_at_period_end, current_period_end, trial_end, last_synced_at
               FROM billing_subscriptions WHERE id = %s""",
            (subscription_id,),
        )
        subscription = cur.fetchone()
        cur.execute(
            """SELECT subscription_id, status, plan_code, cancel_at_period_end, current_period_end, last_synced_at, sync_source
               FROM billing_entitlements_current WHERE user_id = %s AND billing_group_id = %s AND provider = 'stripe'""",
            (scope["user"]["id"], scope["group"]),
        )
        entitlement = cur.fetchone()
        cur.execute("SELECT COUNT(*) AS n FROM billing_subscription_snapshots WHERE subscription_id = %s", (subscription_id,))
        snapshots = cur.fetchone()["n"]
        cur.execute("SELECT COUNT(*) AS n FROM billing_entitlement_history WHERE subscription_id = %s", (subscription_id,))
        history = cur.fetchone()["n"]
    return {"subscription": subscription, "entitlement": entitlement, "snapshots": snapshots, "history": history}


@pytest.fixture
def owner(scopes):  # noqa: F811
    scope = scopes[0]
    return SimpleNamespace(scope=scope, customer=_customer(scope))


def test_first_read_of_a_subscription_is_applied_and_keeps_its_read_time(owner, real_db_conn):
    stored = _subscription(owner.scope, owner.customer, **_stripe_ref(), observed_at=T0)

    assert stored["applied"] == 1 and stored["status"] == "active" and stored["plan_code"] == "plus"
    state = _state(real_db_conn, owner.scope, stored["subscription_id"])
    assert state["subscription"]["last_synced_at"] == _naive(T0)
    assert state["entitlement"]["last_synced_at"] == _naive(T0)
    assert (state["snapshots"], state["history"]) == (1, 1)


def test_read_that_started_before_the_stored_one_is_discarded_without_error(owner, real_db_conn):
    """The cancellation was read at T0; an answer Stripe gave to a read started 5 s earlier arrives after it."""

    stored = _subscription(owner.scope, owner.customer, **_stripe_ref(), observed_at=T0, normalized_status="canceled")
    before = _state(real_db_conn, owner.scope, stored["subscription_id"])
    assert before["subscription"]["status"] == "canceled" and before["entitlement"]["plan_code"] == "free"

    late = _subscription(owner.scope, owner.customer,
                         **_again(stored, observed_at=_seconds(-5), normalized_status="active", cancel_at_period_end=True,
                                  current_period_end=PERIOD_2))

    assert late["applied"] == 0
    # The answer describes the row that stays stored, not the write that was refused.
    assert (late["subscription_id"], late["subscription_ref"]) == (stored["subscription_id"], stored["subscription_ref"])
    assert (late["status"], late["plan_code"]) == ("canceled", "free")
    assert _state(real_db_conn, owner.scope, stored["subscription_id"]) == before, "no row, snapshot or history may change"


def test_read_that_started_after_the_stored_one_replaces_it(owner, real_db_conn):
    stored = _subscription(owner.scope, owner.customer, **_stripe_ref(), observed_at=T0, normalized_status="canceled")

    newer = _subscription(owner.scope, owner.customer, **_again(stored, observed_at=_seconds(60), normalized_status="active"))

    assert newer["applied"] == 1 and newer["status"] == "active"
    state = _state(real_db_conn, owner.scope, stored["subscription_id"])
    assert state["subscription"]["status"] == "active" and state["subscription"]["last_synced_at"] == _naive(_seconds(60))
    assert state["entitlement"]["status"] == "active" and state["entitlement"]["plan_code"] == "plus"
    assert (state["snapshots"], state["history"]) == (2, 2)


def test_read_started_in_the_same_second_as_the_stored_one_is_applied(owner, real_db_conn):
    """Read times have one-second resolution; only a strictly older read is discarded."""

    stored = _subscription(owner.scope, owner.customer, **_stripe_ref(), observed_at=T0, normalized_status="active")

    same_second = _subscription(owner.scope, owner.customer, **_again(stored, observed_at=T0, normalized_status="past_due"))

    assert same_second["applied"] == 1
    assert _state(real_db_conn, owner.scope, stored["subscription_id"])["subscription"]["status"] == "past_due"


def test_write_without_a_read_time_is_applied(owner, real_db_conn):
    stored = _subscription(owner.scope, owner.customer, **_stripe_ref(), observed_at=T0)

    untimed = _subscription(owner.scope, owner.customer, **_again(stored, observed_at=None, normalized_status="paused"))

    assert untimed["applied"] == 1
    state = _state(real_db_conn, owner.scope, stored["subscription_id"])
    assert state["subscription"]["status"] == "paused" and state["subscription"]["last_synced_at"] is not None


@pytest.mark.parametrize("same", [("subscription_id", "subscription_ref"), ("subscription_ref",)], ids=["by_row_id", "by_ref"])
def test_row_stored_before_its_stripe_id_was_known_is_compared_too(owner, real_db_conn, same):
    stored = _subscription(owner.scope, owner.customer, observed_at=T0, normalized_status="canceled")
    before = _state(real_db_conn, owner.scope, stored["subscription_id"])
    incoming = {"subscription_id": _id("bsubrow"), **_stripe_ref(), **_again(stored, same=same)}

    late = _subscription(owner.scope, owner.customer, **{**incoming, "observed_at": _seconds(-1), "normalized_status": "active"})

    assert late["applied"] == 0 and late["subscription_id"] == stored["subscription_id"]
    assert _state(real_db_conn, owner.scope, stored["subscription_id"]) == before

    newer = _subscription(owner.scope, owner.customer, **{**incoming, "observed_at": _seconds(1), "normalized_status": "active"})

    assert newer["applied"] == 1 and newer["subscription_id"] == stored["subscription_id"]
    assert _state(real_db_conn, owner.scope, stored["subscription_id"])["subscription"]["status"] == "active"


def test_renewal_keeps_the_scheduled_cancellation_and_moves_the_period_end(owner, real_db_conn):
    stored = _subscription(owner.scope, owner.customer, **_stripe_ref(), observed_at=T0,
                           cancel_at_period_end=True, current_period_end=PERIOD_1)

    renewed = _subscription(owner.scope, owner.customer,
                            **_again(stored, observed_at=_seconds(60), cancel_at_period_end=True, current_period_end=PERIOD_2))

    assert renewed["applied"] == 1
    state = _state(real_db_conn, owner.scope, stored["subscription_id"])
    for row in (state["subscription"], state["entitlement"]):
        assert row["status"] == "active" and row["cancel_at_period_end"] == 1
        assert row["current_period_end"] == _naive(PERIOD_2)


def test_discarded_read_of_one_subscription_does_not_block_another_user(scopes, real_db_conn):  # noqa: F811
    first, second = scopes
    stored = _subscription(first, _customer(first), **_stripe_ref(), observed_at=T0)

    other = _subscription(second, _customer(second), **_stripe_ref(), observed_at=_seconds(-3600))

    assert other["applied"] == 1 and other["subscription_id"] != stored["subscription_id"]
    assert _state(real_db_conn, second, other["subscription_id"])["subscription"]["status"] == "active"


# --------------------------------------------------------------------------- writes running at once
# These go through `write_subscription_fact`, as the webhook and the worker do: first
# writes that overlap can deadlock in MySQL, and the one rolled back is run again.


def _stripe_object(scope, **changes) -> dict:
    """A Subscription as the Stripe API returns it, carrying the refs Checkout put in its metadata."""

    return {"id": _id("sub"), "object": "subscription", "status": "active", "customer": _id("cus"),
            "cancel_at_period_end": False, "trial_end": None,
            "metadata": {"api_auth_subscription_ref": _id("bsub"), "consumer_plan_code": "plus", "consumer_tier_code": "plus"},
            "items": {"data": [{"current_period_end": int(PERIOD_1.timestamp()), "price": {"id": _id("price")}}]},
            **changes}


def _store(scope, customer, subscription, *, read_started, known_row=None):
    return asyncio.run(subscription_facts.write_subscription_fact(
        subscription=subscription, observe_subscription=db_billing.observe_subscription, config=load_billing_config(),
        user_id=scope["user"]["id"], billing_group_id=scope["group"], customer_id=customer["customer_id"],
        observed_at=read_started, sync_source="webhook", reason="test_read", known_row=known_row,
    ))


def _at_once(*writes):
    """Start every write at the same moment, each on its own connection."""

    barrier = Barrier(len(writes))

    def run(write):
        barrier.wait(timeout=10)
        return write()

    with _real_db(), ThreadPoolExecutor(max_workers=len(writes)) as pool:
        futures = [pool.submit(run, write) for write in writes]
        return [future.result(timeout=30) for future in futures]


@pytest.mark.parametrize("attempt", range(6))
def test_two_reads_stored_at_once_end_with_the_one_that_started_last(owner, real_db_conn, attempt):
    """Whichever commits first, the stored state is the newer read's."""

    subscription = _stripe_object(owner.scope)
    with _real_db():
        first = _store(owner.scope, owner.customer, subscription, read_started=T0)
    row = {"subscription_id": first.subscription_id}

    older, newer = _at_once(
        lambda: _store(owner.scope, owner.customer, {**subscription, "status": "past_due"}, read_started=_seconds(10), known_row=row),
        lambda: _store(owner.scope, owner.customer, {**subscription, "status": "canceled"}, read_started=_seconds(20), known_row=row),
    )

    assert newer.applied is True
    state = _state(real_db_conn, owner.scope, first.subscription_id)
    assert state["subscription"]["status"] == "canceled"
    assert state["subscription"]["last_synced_at"] == _naive(_seconds(20))
    assert state["entitlement"]["status"] == "canceled" and state["entitlement"]["plan_code"] == "free"
    # One history row per write that was applied, and none for a discarded one.
    assert state["history"] == 2 + int(older.applied)


@pytest.mark.parametrize("attempt", range(6))
def test_first_two_reads_of_a_new_subscription_at_once_leave_one_row_with_the_newer_state(owner, real_db_conn, attempt):
    """A new subscriber: Stripe sends `created`, the Checkout completion and the first invoice together."""

    subscription = _stripe_object(owner.scope)

    older, newer = _at_once(
        lambda: _store(owner.scope, owner.customer, {**subscription, "status": "incomplete"}, read_started=_seconds(1)),
        lambda: _store(owner.scope, owner.customer, {**subscription, "status": "active"}, read_started=_seconds(2)),
    )

    assert newer.applied is True and older.subscription_id == newer.subscription_id
    real_db_conn.rollback()
    with real_db_conn.cursor() as cur:
        cur.execute("SELECT id FROM billing_subscriptions WHERE billing_group_id = %s", (owner.scope["group"],))
        assert [row["id"] for row in cur.fetchall()] == [newer.subscription_id]
    state = _state(real_db_conn, owner.scope, newer.subscription_id)
    assert state["subscription"]["status"] == "active"
    assert state["entitlement"]["status"] == "active" and state["entitlement"]["plan_code"] == "plus"


@pytest.mark.parametrize("attempt", range(6))
def test_writes_for_two_users_at_once_are_both_stored(scopes, real_db_conn, attempt):  # noqa: F811
    first, second = scopes
    customers = _customer(first), _customer(second)

    written = _at_once(
        lambda: _store(first, customers[0], _stripe_object(first), read_started=T0),
        lambda: _store(second, customers[1], _stripe_object(second, status="trialing"), read_started=T0),
    )

    assert [item.applied for item in written] == [True, True]
    assert _state(real_db_conn, first, written[0].subscription_id)["entitlement"]["status"] == "active"
    assert _state(real_db_conn, second, written[1].subscription_id)["entitlement"]["status"] == "trialing"


# --------------------------------------------------------------------------- the webhook on MySQL

WEBHOOK_SECRET = "whsec_subscription_read_real_db"


@pytest.fixture
def webhook(scopes, monkeypatch, real_db_conn):  # noqa: F811
    """The route with its real procedures; only the Stripe API and the group's credentials are doubles."""

    from src.routes import stripe_webhooks
    from src.Util.stripe.config import SUPPORTED_STRIPE_API_VERSION
    from src.Util.stripe.security import compute_stripe_webhook_signature

    scope = scopes[0]
    monkeypatch.setenv("BILLING_ENABLED", "true")
    monkeypatch.setenv("STRIPE_WEBHOOKS_ENABLED", "true")
    monkeypatch.setattr(stripe_webhooks, "get_billing_group_by_hash",
                        lambda **_: {"id": scope["group"], "status": "active", "webhooks_enabled": True})
    monkeypatch.setattr(stripe_webhooks, "get_stripe_account_secrets_for_group",
                        lambda **_: SimpleNamespace(webhook_secret=WEBHOOK_SECRET))
    monkeypatch.setattr(stripe_webhooks, "_invalidate_user_sessions", lambda *_: None)
    stripe_id, customer_id = _id("sub"), _id("cus")
    metadata = {"user_hash": scope["user"]["user_hash"], "project_hash": scope["project"]["project_hash"],
                "consumer_plan_code": "plus", "consumer_tier_code": "plus"}

    def subscription(**changes):
        return {"id": stripe_id, "object": "subscription", "status": "active", "customer": customer_id,
                "cancel_at_period_end": False, "trial_end": None, "metadata": metadata,
                "items": {"data": [{"current_period_end": int(PERIOD_1.timestamp()), "price": {"id": _id("price")}}]},
                **changes}

    stripe = stripe_subscriptions.install(monkeypatch, subscription())
    app = FastAPI()
    app.include_router(stripe_webhooks.router)

    async def post(event_type, obj):
        payload = {"id": _id("evt"), "object": "event", "type": event_type,
                   "api_version": SUPPORTED_STRIPE_API_VERSION, "data": {"object": obj}}
        raw = json.dumps(payload).encode()
        timestamp = int(time.time())
        signature = compute_stripe_webhook_signature(raw_body=raw, timestamp=timestamp, webhook_secret=WEBHOOK_SECRET)
        with _real_db():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as http:
                return await http.post("/webhooks/stripe/read-order-group", content=raw,
                                       headers={"Stripe-Signature": f"t={timestamp},v1={signature}"})

    def invoice_paid():
        return {"id": _id("in"), "object": "invoice", "status": "paid", "billing_reason": "subscription_cycle",
                "customer": customer_id, "metadata": {},
                "parent": {"type": "subscription_details",
                           "subscription_details": {"metadata": metadata, "subscription": stripe_id}}}

    def stored():
        real_db_conn.rollback()
        with real_db_conn.cursor() as cur:
            cur.execute(
                """SELECT id, status, plan_code, cancel_at_period_end, current_period_end, last_synced_at
                   FROM billing_subscriptions WHERE billing_group_id = %s""",
                (scope["group"],),
            )
            [row] = cur.fetchall()
            cur.execute(
                "SELECT status, plan_code FROM billing_entitlements_current WHERE user_id = %s AND billing_group_id = %s",
                (scope["user"]["id"], scope["group"]),
            )
            row["entitlement"] = cur.fetchone()
        return row

    def outcomes():
        real_db_conn.rollback()
        with real_db_conn.cursor() as cur:
            cur.execute(
                """SELECT status, JSON_UNQUOTE(JSON_EXTRACT(sanitized_metadata, '$.outcome')) AS outcome
                   FROM billing_webhook_deliveries WHERE billing_group_id = %s ORDER BY received_at, id""",
                (scope["group"],),
            )
            return sorted((row["status"], row["outcome"]) for row in cur.fetchall())

    return SimpleNamespace(post=post, stripe=stripe, subscription=subscription, invoice_paid=invoice_paid,
                           stored=stored, outcomes=outcomes, module=stripe_webhooks, scope=scope)


@pytest.mark.asyncio
async def test_renewal_invoice_keeps_cancel_at_period_end_in_the_stored_row(webhook):
    webhook.stripe.set(webhook.subscription(cancel_at_period_end=True))
    assert (await webhook.post("customer.subscription.updated", webhook.subscription(cancel_at_period_end=True))).status_code == 200
    assert webhook.stored()["cancel_at_period_end"] == 1

    # Stripe renews it; the invoice says nothing about the scheduled cancellation.
    webhook.stripe.set(webhook.subscription(
        cancel_at_period_end=True,
        items={"data": [{"current_period_end": int(PERIOD_2.timestamp()), "price": {"id": _id("price")}}]},
    ))
    response = await webhook.post("invoice.paid", webhook.invoice_paid())

    assert (response.status_code, response.json()) == (200, {"success": True, "status": "accepted"})
    row = webhook.stored()
    assert row["status"] == "active" and row["cancel_at_period_end"] == 1
    assert row["current_period_end"] == _naive(PERIOD_2)
    assert row["entitlement"] == {"status": "active", "plan_code": "plus"}


@pytest.mark.asyncio
async def test_events_delivered_out_of_order_leave_the_canceled_subscription_canceled(webhook):
    assert (await webhook.post("customer.subscription.created", webhook.subscription())).status_code == 200
    assert webhook.stored()["status"] == "active"

    webhook.stripe.set(webhook.subscription(status="canceled"))
    assert (await webhook.post("customer.subscription.deleted", webhook.subscription(status="canceled"))).status_code == 200
    # Both were sent before the cancellation and say the subscription is active.
    late_update = await webhook.post("customer.subscription.updated", webhook.subscription(status="active"))
    late_invoice = await webhook.post("invoice.paid", webhook.invoice_paid())

    assert late_update.status_code == 200 and late_invoice.status_code == 200
    row = webhook.stored()
    assert row["status"] == "canceled"
    assert row["entitlement"] == {"status": "canceled", "plan_code": "free"}


@pytest.mark.asyncio
async def test_slow_read_that_finishes_after_a_newer_one_is_discarded_and_the_event_ends_processed(webhook, monkeypatch):
    read_times = iter([_seconds(0), _seconds(30), _seconds(20)])
    monkeypatch.setattr(webhook.module.subscription_facts, "read_started_at", lambda: next(read_times))
    assert (await webhook.post("customer.subscription.created", webhook.subscription())).status_code == 200

    # The read for the cancellation started at +30 s and was stored first.
    webhook.stripe.set(webhook.subscription(status="canceled"))
    assert (await webhook.post("customer.subscription.deleted", webhook.subscription(status="canceled"))).status_code == 200
    # A read started at +20 s, answered while the subscription was still active, is stored after it.
    webhook.stripe.set(webhook.subscription(status="active"))
    slow = await webhook.post("customer.subscription.updated", webhook.subscription())

    assert (slow.status_code, slow.json()) == (200, {"success": True, "status": "accepted"})
    row = webhook.stored()
    assert row["status"] == "canceled" and row["last_synced_at"] == _naive(_seconds(30))
    assert row["entitlement"] == {"status": "canceled", "plan_code": "free"}
    assert webhook.outcomes() == [
        ("processed", "facts_written"), ("processed", "facts_written"), ("processed", "stale_observation_discarded"),
    ]
