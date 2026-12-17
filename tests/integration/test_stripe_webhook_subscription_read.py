"""The Stripe webhook stores the subscription Stripe holds, not the one the event describes.

Stripe does not deliver events in order, and an invoice or a Checkout Session says nothing
reliable about the subscription behind it. A late `customer.subscription.updated` used to
bring a canceled plan back, `invoice.paid` used to mark a canceled subscription `active`
and drop `cancel_at_period_end`, and the first invoice of a free trial used to turn
`trialing` into `active`.

For every subscription, invoice, and subscription Checkout event the route now reads the
subscription from Stripe and stores what it gets. `Harness.stripe` is that API here. The
rule that discards a read older than the stored one lives in SQL and is tested on MySQL in
`test_billing_subscription_read_order_real_db.py`.
"""

from __future__ import annotations

import asyncio
import threading
from datetime import datetime, timezone
from typing import Any

import pytest

from src.Util.billing.config import load_billing_config
from src.Util.billing.security import hmac_provider_ref
from src.Util.stripe.client import StripeAPIError
from tests.helpers import stripe_subscriptions
from tests.helpers.stripe_subscriptions import FIXTURE_SUBSCRIPTION_ID, fixture_subscription
from tests.integration.test_stripe_webhook_delivery_ledger import (
    ACCEPTED,
    RETRYABLE,
    SUBSCRIPTION_LOOKUP,
    Harness,
    _database_down,
    _fixture,
    _payload,
    _raw,
    _route_module,
)
from tests.unit.test_billing_sync_worker import _FakeDb, _FakeStripe, _config, _encrypted, _job_row, _worker


IGNORED = {"success": True, "status": "ignored_noop"}
PERIOD_END = datetime(2030, 2, 1, tzinfo=timezone.utc)  # 1896134400 in the fixtures

# Every kind of event that names a subscription.
SUBSCRIPTION_EVENTS = [
    "customer_subscription_created.json",
    "customer_subscription_updated.json",
    "customer_subscription_deleted.json",
    "invoice_paid.json",
    "invoice_payment_failed.json",
    "checkout_session_completed_subscription.json",
]


def _invoice_paid(**invoice_changes: Any) -> bytes:
    payload = _payload("invoice_paid.json")
    payload["data"]["object"].update(invoice_changes)
    return _raw(payload)


# --------------------------------------------------------------------------- the stored state is Stripe's


@pytest.mark.asyncio
async def test_late_update_saying_active_does_not_revive_a_canceled_subscription(monkeypatch):
    """Stripe delivered `deleted` first and this `updated` (written while still active) after it."""

    harness = Harness(monkeypatch, lookup={**SUBSCRIPTION_LOOKUP, "subscription_status": "canceled"})
    harness.stripe.set(fixture_subscription(status="canceled"))
    event = _payload("customer_subscription_updated.json")
    assert event["data"]["object"]["status"] == "active"

    response = await harness.post(_raw(event))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    [observed] = harness.observed
    assert observed["normalized_status"] == "canceled"
    assert observed["subscription_id"] == "bsubrow-1"
    assert harness.delivery["status"] == "processed"


@pytest.mark.asyncio
async def test_paid_invoice_of_a_canceled_subscription_leaves_it_canceled(monkeypatch):
    harness = Harness(monkeypatch, lookup={**SUBSCRIPTION_LOOKUP, "subscription_status": "canceled"})
    harness.stripe.set(fixture_subscription(status="canceled"))

    response = await harness.post(_fixture("invoice_paid.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    [observed] = harness.observed
    assert observed["normalized_status"] == "canceled"


@pytest.mark.asyncio
async def test_renewal_invoice_keeps_the_scheduled_cancellation_and_the_period_end(monkeypatch):
    """An invoice has neither field; storing its own view erased both."""

    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    harness.stripe.set(fixture_subscription(cancel_at_period_end=True))

    response = await harness.post(_fixture("invoice_paid.json"))

    assert response.status_code == 200
    [observed] = harness.observed
    assert observed["normalized_status"] == "active"
    assert observed["cancel_at_period_end"] is True
    assert observed["current_period_end"] == PERIOD_END


@pytest.mark.asyncio
async def test_zero_invoice_of_a_free_trial_leaves_the_subscription_trialing(monkeypatch):
    harness = Harness(monkeypatch)
    harness.stripe.set(fixture_subscription(status="trialing", trial_end=1896134400))

    response = await harness.post(_invoice_paid(billing_reason="subscription_create", amount_paid=0, amount_due=0))

    assert response.status_code == 200
    [observed] = harness.observed
    assert observed["normalized_status"] == "trialing"
    assert observed["trial_end"] == PERIOD_END


@pytest.mark.asyncio
async def test_checkout_completion_delivered_after_the_cancellation_leaves_it_canceled(monkeypatch):
    harness = Harness(monkeypatch, lookup={**SUBSCRIPTION_LOOKUP, "subscription_status": "canceled"})
    harness.stripe.set(fixture_subscription(status="canceled"))

    response = await harness.post(_fixture("checkout_session_completed_subscription.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    [observed] = harness.observed
    assert observed["normalized_status"] == "canceled"
    assert observed["subscription_id"] == "bsubrow-1"


@pytest.mark.asyncio
async def test_deleted_event_stores_the_canceled_subscription_stripe_returns(monkeypatch):
    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    harness.stripe.set(fixture_subscription(status="canceled"))

    response = await harness.post(_fixture("customer_subscription_deleted.json"))

    assert response.status_code == 200
    [observed] = harness.observed
    assert observed["normalized_status"] == "canceled"
    assert observed["reason"] == "subscription_deleted"


@pytest.mark.asyncio
@pytest.mark.parametrize("filename", SUBSCRIPTION_EVENTS)
async def test_every_subscription_event_stores_only_what_stripe_returns(monkeypatch, filename):
    """`paused` appears in none of the events, so it can only have come from the read."""

    harness = Harness(monkeypatch)
    harness.stripe.set(fixture_subscription(status="paused"))

    response = await harness.post(_fixture(filename))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    [read] = harness.stripe.reads
    assert read["subscription_id"] == FIXTURE_SUBSCRIPTION_ID
    [observed] = harness.observed
    assert observed["normalized_status"] == "paused"
    assert observed["sync_source"] == "webhook"
    assert observed["provider_subscription_id_hmac"] == hmac_provider_ref(
        provider="stripe", kind="subscription_id", raw_id=FIXTURE_SUBSCRIPTION_ID, secret=load_billing_config().id_hmac_secret
    )
    assert harness.jobs == [], "the state was read in this request; no job has to fetch it"
    assert harness.delivery["status"] == "processed" and harness.delivery["outcome"] == "facts_written"


# --------------------------------------------------------------------------- how the read is made


@pytest.mark.asyncio
async def test_subscription_is_read_with_the_billing_group_of_the_webhook_url(monkeypatch):
    harness = Harness(monkeypatch)

    await harness.post(_fixture("invoice_paid.json"))

    [read] = harness.stripe.reads
    assert read["billing_group_id"] == "bg-1"
    assert read["subscription_id"] == FIXTURE_SUBSCRIPTION_ID


@pytest.mark.asyncio
async def test_stripe_is_read_on_a_reader_thread_while_the_event_loop_keeps_serving(monkeypatch):
    harness = Harness(monkeypatch)
    reading, release = threading.Event(), threading.Event()
    stripe_read = harness.stripe.read

    def _slow_read(**kwargs):
        reading.set()
        release.wait(10)
        return stripe_read(**kwargs)

    monkeypatch.setattr(_route_module(), "read_subscription", _slow_read)

    request = asyncio.create_task(harness.post(_fixture("customer_subscription_updated.json")))
    try:
        while not reading.is_set():
            await asyncio.sleep(0.005)
        # Stripe has not answered. A handler blocking the loop would never get here.
        await asyncio.sleep(0.02)
        assert not request.done()
        assert harness.observed == [], "nothing is stored before Stripe answers"
    finally:
        release.set()
    response = await request

    assert response.status_code == 200
    [read] = harness.stripe.reads
    assert read["thread"].startswith("stripe-webhook-read")
    assert read["thread"] != threading.current_thread().name
    assert len(harness.observed) == 1


@pytest.mark.asyncio
async def test_stored_fact_carries_the_time_the_read_started(monkeypatch):
    """The database compares this time to discard a slow read that finishes after a newer one."""

    harness = Harness(monkeypatch)
    module = _route_module()
    read_started = datetime(2030, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    order: list[str] = []
    stripe_read = harness.stripe.read

    def _clock():
        order.append("clock")
        return read_started

    def _read(**kwargs):
        order.append("stripe")
        return stripe_read(**kwargs)

    monkeypatch.setattr(module.subscription_facts, "read_started_at", _clock)
    monkeypatch.setattr(module, "read_subscription", _read)

    await harness.post(_fixture("customer_subscription_updated.json"))

    assert order == ["clock", "stripe"], "the time is taken before asking Stripe, once"
    [observed] = harness.observed
    assert observed["observed_at"] == read_started


@pytest.mark.asyncio
async def test_read_the_database_finds_older_than_the_stored_one_ends_processed_without_dropping_the_cache(monkeypatch):
    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    module = _route_module()
    invalidated: list[str] = []
    monkeypatch.setattr(module, "_invalidate_user_sessions", invalidated.append)
    monkeypatch.setattr(
        module, "observe_subscription", lambda **kwargs: {"subscription_id": kwargs["subscription_id"], "applied": 0}
    )

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.delivery["status"] == "processed" and harness.delivery["outcome"] == "stale_observation_discarded"
    assert harness.jobs == [], "the newer state is already stored"
    assert invalidated == [], "nothing changed, so no cached plan is dropped"


# --------------------------------------------------------------------------- events without a subscription


@pytest.mark.asyncio
async def test_invoice_without_a_subscription_writes_nothing(monkeypatch):
    """A one-off invoice used to create an `active` subscription with no Stripe id."""

    harness = Harness(monkeypatch)

    response = await harness.post(_invoice_paid(billing_reason="manual", parent=None))

    assert (response.status_code, response.json()) == (200, IGNORED)
    assert harness.stripe.reads == [] and harness.observed == [] and harness.jobs == []
    assert harness.delivery["status"] == "ignored" and harness.delivery["outcome"] == "no_subscription_in_event"


@pytest.mark.asyncio
async def test_subscription_checkout_that_names_no_subscription_writes_nothing(monkeypatch):
    harness = Harness(monkeypatch)
    payload = _payload("checkout_session_completed_subscription.json")
    payload["data"]["object"]["subscription"] = None

    response = await harness.post(_raw(payload))

    assert (response.status_code, response.json()) == (200, IGNORED)
    assert harness.stripe.reads == [] and harness.observed == [] and harness.jobs == []
    assert harness.delivery["outcome"] == "no_subscription_in_event"


@pytest.mark.asyncio
async def test_checkout_in_a_mode_api_auth_does_not_sell_writes_nothing(monkeypatch):
    harness = Harness(monkeypatch)
    payload = _payload("checkout_session_completed_subscription.json")
    payload["data"]["object"]["mode"] = "setup"

    response = await harness.post(_raw(payload))

    assert (response.status_code, response.json()) == (200, IGNORED)
    assert harness.stripe.reads == [] and harness.observed == [] and harness.purchases == []
    assert harness.delivery["status"] == "ignored" and harness.delivery["outcome"] == "no_mutation"


# --------------------------------------------------------------------------- Stripe cannot be read


@pytest.mark.asyncio
@pytest.mark.parametrize("filename", SUBSCRIPTION_EVENTS)
async def test_failed_read_stores_nothing_from_the_event_and_queues_a_job(monkeypatch, filename):
    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    harness.stripe.fail = stripe_subscriptions.provider_unavailable()

    response = await harness.post(_fixture(filename))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.observed == [], "the event's own view of the subscription is never stored"
    [job] = harness.jobs
    assert job["job_type"] == "subscription" and job["subscription_id"] == "bsubrow-1"
    assert job["user_id"] == "usr-1" and job["billing_group_id"] == "bg-1" and job["customer_id"] == "bcustrow-1"
    assert harness.delivery["status"] == "resync_required" and harness.delivery["outcome"] == "subscription_read_failed"


@pytest.mark.asyncio
async def test_failed_read_of_a_subscription_not_stored_yet_queues_a_user_level_job(monkeypatch):
    harness = Harness(monkeypatch)
    harness.stripe.fail = stripe_subscriptions.provider_unavailable()

    response = await harness.post(_fixture("customer_subscription_created.json"))

    assert response.status_code == 200
    [job] = harness.jobs
    # No subscription row exists, so the job cannot reference one: it reads through the customer.
    assert job["job_type"] == "webhook_resync" and job["subscription_id"] is None
    assert job["customer_id"] == "bcustrow-1"
    assert harness.delivery["status"] == "resync_required"


@pytest.mark.asyncio
async def test_failed_read_whose_job_cannot_be_queued_answers_500_and_the_retry_stores_it(monkeypatch):
    harness = Harness(monkeypatch)
    harness.stripe.fail = stripe_subscriptions.provider_unavailable()
    harness.fail_enqueue = _database_down()
    raw = _fixture("invoice_paid.json")

    failed = await harness.post(raw)

    assert (failed.status_code, failed.json()) == (500, RETRYABLE)
    assert harness.observed == []
    assert harness.delivery["status"] == "failed" and harness.delivery["outcome"] == "subscription_read_failed"

    harness.stripe.fail = None
    retry = await harness.post(raw)

    assert (retry.status_code, retry.json()) == (200, ACCEPTED)
    assert len(harness.observed) == 1 and harness.delivery["status"] == "processed"


@pytest.mark.asyncio
async def test_job_no_worker_would_run_does_not_count_as_a_repair(monkeypatch):
    """With billing sync off the worker completes jobs without reading Stripe."""

    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    monkeypatch.setenv("BILLING_SYNC_ENABLED", "false")
    monkeypatch.setenv("STRIPE_SYNC_ENABLED", "false")
    harness.stripe.fail = stripe_subscriptions.provider_unavailable()

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert (response.status_code, response.json()) == (500, RETRYABLE)
    assert harness.jobs == []
    assert harness.delivery["status"] == "failed" and harness.delivery["outcome"] == "subscription_read_failed"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [
        StripeAPIError(status_code=None, code="api_connection_error"),
        StripeAPIError(status_code=429, code="rate_limit"),
        StripeAPIError(status_code=401, code="invalid_api_key"),
        RuntimeError("billing group credentials could not be loaded"),
    ],
    ids=["no_connection", "rate_limited", "key_refused", "credentials_unavailable"],
)
async def test_any_read_failure_other_than_not_found_can_be_retried(monkeypatch, error):
    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    harness.stripe.fail = error

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert response.status_code == 200
    assert harness.observed == [] and len(harness.jobs) == 1
    assert harness.delivery["status"] == "resync_required" and harness.delivery["outcome"] == "subscription_read_failed"


@pytest.mark.asyncio
async def test_read_that_outlasts_the_deadline_is_abandoned_and_never_stored(monkeypatch):
    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    module = _route_module()
    release, finished = threading.Event(), threading.Event()
    stripe_read = harness.stripe.read

    def _hung_read(**kwargs):
        release.wait(10)
        try:
            return stripe_read(**kwargs)
        finally:
            finished.set()

    monkeypatch.setattr(module, "read_subscription", _hung_read)
    monkeypatch.setattr(module.constants, "STRIPE_WEBHOOK_SUBSCRIPTION_READ_DEADLINE_SECONDS", 0.05)

    try:
        response = await harness.post(_fixture("customer_subscription_updated.json"))
    finally:
        release.set()

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.delivery["status"] == "resync_required" and harness.delivery["outcome"] == "subscription_read_failed"
    assert len(harness.jobs) == 1
    # The answer that arrives after the deadline is dropped.
    assert await asyncio.to_thread(finished.wait, 5)
    await asyncio.sleep(0.02)
    assert harness.observed == []


@pytest.mark.asyncio
async def test_subscription_stripe_does_not_have_is_acknowledged_and_left_failed(monkeypatch):
    """Asking again gives the same 404, so neither Stripe's retry nor a job can help."""

    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    harness.stripe.clear()

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.observed == [] and harness.jobs == []
    assert harness.delivery["status"] == "failed" and harness.delivery["outcome"] == "subscription_not_found_at_provider"


@pytest.mark.asyncio
async def test_answer_about_another_subscription_is_not_stored(monkeypatch):
    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    monkeypatch.setattr(
        _route_module(), "read_subscription", lambda **_: fixture_subscription(id="sub_test_some_other_subscription")
    )

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert response.status_code == 200
    assert harness.observed == [] and len(harness.jobs) == 1
    assert harness.delivery["outcome"] == "subscription_read_failed"


# --------------------------------------------------------------------------- the read switched off


@pytest.mark.asyncio
@pytest.mark.parametrize("filename", SUBSCRIPTION_EVENTS)
async def test_with_the_read_switched_off_every_subscription_event_goes_to_a_job(monkeypatch, filename):
    """`STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED=false` moves the read to the worker; it never brings the event's status back."""

    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    monkeypatch.setenv("STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED", "false")

    response = await harness.post(_fixture(filename))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.stripe.reads == [] and harness.observed == []
    [job] = harness.jobs
    assert job["job_type"] == "subscription" and job["subscription_id"] == "bsubrow-1"
    assert harness.delivery["status"] == "resync_required" and harness.delivery["outcome"] == "subscription_read_disabled"


@pytest.mark.asyncio
async def test_with_the_read_and_billing_sync_both_off_the_event_answers_500(monkeypatch):
    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    monkeypatch.setenv("STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED", "false")
    monkeypatch.setenv("BILLING_SYNC_ENABLED", "false")
    monkeypatch.setenv("STRIPE_SYNC_ENABLED", "false")

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert (response.status_code, response.json()) == (500, RETRYABLE)
    assert harness.observed == [] and harness.jobs == []
    assert harness.delivery["status"] == "failed" and harness.delivery["outcome"] == "subscription_read_disabled"


# --------------------------------------------------------------------------- one writer for webhook and worker

# What each caller legitimately sets for itself: fresh row ids, where the read came from,
# when it started, and the ciphertext (encrypted with a random nonce on every write).
_CALLER_FIELDS = {
    "snapshot_id",
    "history_id",
    "current_id",
    "observed_at",
    "sync_source",
    "reason",
    "safe_metadata",
    "provider_subscription_id_ciphertext",
}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "stripe_state",
    [
        {"status": "active"},
        {"status": "active", "cancel_at_period_end": True},
        {"status": "trialing", "trial_end": 1896134400},
        {"status": "past_due"},
        {"status": "canceled"},
        {"status": "paused"},
        {"status": "incomplete_expired"},
    ],
    ids=lambda state: "+".join(f"{key}={value}" for key, value in state.items()),
)
async def test_webhook_and_worker_store_the_same_row_for_the_same_stripe_object(monkeypatch, stripe_state):
    """They used to build the row separately and disagreed on status, period end and labels."""

    subscription = fixture_subscription(**stripe_state)
    stored_row = {**SUBSCRIPTION_LOOKUP, "plan_code": "magic_worlds_plus", "tier_code": "artisan", "tier_name": "Artisan"}

    harness = Harness(monkeypatch, lookup=stored_row)
    harness.stripe.set(subscription)
    response = await harness.post(_fixture("invoice_paid.json"))
    assert response.status_code == 200
    [from_webhook] = harness.observed

    config = _config()
    ciphertext, key_id = _encrypted(FIXTURE_SUBSCRIPTION_ID, config)
    database = _FakeDb(
        context={
            "user_id": "usr-1",
            "billing_group_id": "bg-1",
            "customer_id": "bcustrow-1",
            "subscription_id": "bsubrow-1",
            "subscription_ref": SUBSCRIPTION_LOOKUP["subscription_ref"],
            "provider_subscription_id_ciphertext": ciphertext,
            "subscription_provider_ref_key_id": key_id,
        },
        lookup=stored_row,
    )
    worker, _ = _worker(monkeypatch, client=_FakeStripe(subscription=subscription), db=database, config=config)
    item = await worker._process_claimed_job(_job_row("subscription", subscription_id="bsubrow-1"))
    assert item.status == "completed", item
    [from_worker] = database.observed

    def _row(written: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in written.items() if key not in _CALLER_FIELDS}

    assert _row(from_webhook) == _row(from_worker)
    assert (from_webhook["sync_source"], from_worker["sync_source"]) == ("webhook", "api_pull")
