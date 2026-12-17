"""A stored subscription that ends makes the service look for another one of the same user.

A user has one place for a subscription per billing group. While a stored subscription
holds it, the database refuses any other subscription of that user there, and the webhook
answers the refused event `200` and queues nothing for it: delivering it again would be
refused the same way. So a subscription paid while the place was taken is stored by no
event of its own.

When the webhook or the sync worker stores the subscription that held the place as ended,
it queues a user-level sync job. That job lists the customer's subscriptions at Stripe and
stores the live one. These tests use doubles for the database and Stripe; the same path on
MySQL, with the real route and the real worker, is in
`test_billing_subscription_slot_real_db.py`.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from src.Util.billing import sync as billing_sync
from src.Util.billing.config import load_billing_config
from src.Util.billing.status import NORMALIZED_SUBSCRIPTION_STATUSES, SUBSCRIPTION_STATUSES_HOLDING_THE_SLOT
from tests.helpers.stripe_subscriptions import fixture_subscription
from tests.integration.test_stripe_webhook_delivery_ledger import (
    ACCEPTED,
    SUBSCRIPTION_LOOKUP,
    Harness,
    _database_down,
    _fixture,
    _route_module,
)
from tests.unit.test_billing_sync_worker import _FakeDb, _FakeStripe, _config, _encrypted, _job_row, _subscription, _worker


HOLDING = sorted(SUBSCRIPTION_STATUSES_HOLDING_THE_SLOT)
ENDED = sorted(set(NORMALIZED_SUBSCRIPTION_STATUSES) - SUBSCRIPTION_STATUSES_HOLDING_THE_SLOT)
# What Stripe reports for a subscription that is over, and the status it is stored with.
STRIPE_ENDED = ["canceled", "incomplete_expired"]


def _user_resync_key(*, user_id: str = "usr-1", billing_group_id: str = "bg-1") -> bytes:
    """The dedupe key of the job, from the user and the group alone."""

    return billing_sync.sync_job_dedupe_hmac(
        provider="stripe",
        job_type="webhook_resync",
        secret=load_billing_config().id_hmac_secret,
        user_id=user_id,
        billing_group_id=billing_group_id,
        reason="subscription_ended",
    )


def _stored(status: str) -> dict[str, Any]:
    """What the scope lookup returns for a subscription already stored with `status`."""

    return {**SUBSCRIPTION_LOOKUP, "subscription_status": status}


# --------------------------------------------------------------------------- webhook


@pytest.mark.parametrize("stripe_status", STRIPE_ENDED)
@pytest.mark.parametrize("previous", HOLDING)
@pytest.mark.asyncio
async def test_webhook_queues_a_user_resync_when_the_subscription_holding_the_place_ends(monkeypatch, previous, stripe_status):
    harness = Harness(monkeypatch, lookup=_stored(previous))
    harness.stripe.set(fixture_subscription(status=stripe_status))

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    [observed] = harness.observed
    assert observed["normalized_status"] == "canceled"
    assert harness.delivery["status"] == "processed" and harness.delivery["outcome"] == "facts_written"
    [job] = harness.jobs
    assert job["job_type"] == "webhook_resync"
    assert (job["user_id"], job["billing_group_id"]) == ("usr-1", "bg-1")
    # A user-level job: it names no row, so the worker lists the customer's subscriptions.
    assert job["subscription_id"] is None and job["purchase_id"] is None and job["customer_id"] is None
    assert job["project_id"] is None
    assert job["dedupe_key_hmac"] == _user_resync_key()
    assert (job["priority"], job["source"]) == (3, "webhook")
    assert job["sanitized_metadata"]["reason"] == "subscription_ended"
    assert job["sanitized_metadata"]["billing_group_id"] == "bg-1"


@pytest.mark.parametrize(
    "fixture",
    ["customer_subscription_deleted.json", "invoice_payment_failed.json", "checkout_session_completed_subscription.json"],
)
@pytest.mark.asyncio
async def test_any_event_of_the_subscription_that_finds_it_ended_queues_the_resync(monkeypatch, fixture):
    """Which event arrives when a subscription ends is Stripe's choice; what counts is what it reads."""

    harness = Harness(monkeypatch, lookup=_stored("incomplete"))
    harness.stripe.set(fixture_subscription(status="incomplete_expired"))

    response = await harness.post(_fixture(fixture))

    assert response.status_code == 200
    assert [job["sanitized_metadata"]["reason"] for job in harness.jobs] == ["subscription_ended"]


@pytest.mark.parametrize("previous", ENDED)
@pytest.mark.asyncio
async def test_event_of_a_subscription_already_stored_as_ended_queues_nothing(monkeypatch, previous):
    """Every later event of a canceled subscription would otherwise list the customer again."""

    harness = Harness(monkeypatch, lookup=_stored(previous))
    harness.stripe.set(fixture_subscription(status="canceled"))

    response = await harness.post(_fixture("customer_subscription_deleted.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert len(harness.observed) == 1 and harness.jobs == []


@pytest.mark.asyncio
async def test_subscription_first_stored_as_ended_queues_nothing(monkeypatch):
    """It never held the place, so it kept no other subscription out."""

    harness = Harness(monkeypatch)  # no row for this subscription yet
    harness.stripe.set(fixture_subscription(status="canceled"))

    response = await harness.post(_fixture("customer_subscription_deleted.json"))

    assert response.status_code == 200
    [observed] = harness.observed
    assert observed["normalized_status"] == "canceled"
    assert harness.jobs == []


@pytest.mark.parametrize(("previous", "stripe_status"), [("incomplete", "active"), ("active", "past_due"), ("trialing", "active")])
@pytest.mark.asyncio
async def test_subscription_that_keeps_the_place_queues_nothing(monkeypatch, previous, stripe_status):
    harness = Harness(monkeypatch, lookup=_stored(previous))
    harness.stripe.set(fixture_subscription(status=stripe_status))

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert response.status_code == 200
    assert len(harness.observed) == 1 and harness.jobs == []


@pytest.mark.asyncio
async def test_read_the_database_discarded_queues_nothing(monkeypatch):
    """A newer read is already stored: this one changed nothing, so it freed nothing."""

    harness = Harness(monkeypatch, lookup=_stored("active"))
    harness.stripe.set(fixture_subscription(status="canceled"))
    monkeypatch.setattr(
        _route_module(), "observe_subscription", lambda **kwargs: {"subscription_id": kwargs["subscription_id"], "applied": 0}
    )

    response = await harness.post(_fixture("customer_subscription_deleted.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.delivery["outcome"] == "stale_observation_discarded"
    assert harness.jobs == []


@pytest.mark.asyncio
async def test_with_sync_off_the_ended_subscription_is_stored_and_no_job_is_queued(monkeypatch):
    """The worker completes jobs without running them while sync is off; a job would repair nothing."""

    harness = Harness(monkeypatch, lookup=_stored("active"))
    monkeypatch.setenv("BILLING_SYNC_ENABLED", "false")
    monkeypatch.setenv("STRIPE_SYNC_ENABLED", "false")
    harness.stripe.set(fixture_subscription(status="canceled"))

    response = await harness.post(_fixture("customer_subscription_deleted.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.delivery["status"] == "processed"
    assert len(harness.observed) == 1 and harness.jobs == []


@pytest.mark.asyncio
async def test_job_that_cannot_be_queued_does_not_fail_the_event(monkeypatch, caplog):
    """The event's own fact is stored. Answering 500 would make Stripe deliver it again for nothing."""

    harness = Harness(monkeypatch, lookup=_stored("active"))
    harness.stripe.set(fixture_subscription(status="canceled"))
    harness.fail_enqueue = _database_down()

    with caplog.at_level(logging.INFO, logger="src.routes.stripe_webhooks"):
        response = await harness.post(_fixture("customer_subscription_deleted.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.delivery["status"] == "processed" and harness.delivery["outcome"] == "facts_written"
    assert len(harness.observed) == 1 and harness.jobs == []
    assert "user resync not queued" in caplog.text


# --------------------------------------------------------------------------- sync worker


class _Db(_FakeDb):
    """`_FakeDb` plus the job queue."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.jobs: list[dict[str, Any]] = []
        self.fail_enqueue: Exception | None = None

    def enqueue_sync_job(self, **kwargs: Any) -> dict[str, Any]:
        if self.fail_enqueue is not None:
            raise self.fail_enqueue
        self.jobs.append(kwargs)
        return {"job_id": kwargs["job_id"], "job_status": "pending"}


def _subscription_context(config, *, stored_status: str | None) -> dict[str, Any]:
    """The sync context of a subscription job: the stored row and its encrypted Stripe id."""

    ciphertext, key_id = _encrypted("sub_test_first", config)
    return {
        "user_id": "usr-1",
        "billing_group_id": "bg-1",
        "customer_id": "bcustrow-1",
        "subscription_id": "bsubrow-1",
        "subscription_ref": "bsub-first",
        "subscription_status": stored_status,
        "provider_subscription_id_ciphertext": ciphertext,
        "subscription_provider_ref_key_id": key_id,
    }


def _customer_context(config) -> dict[str, Any]:
    ciphertext, key_id = _encrypted("cus_test_fixture_project_001", config)
    return {
        "user_id": "usr-1",
        "billing_group_id": "bg-1",
        "customer_id": "bcustrow-1",
        "customer_ref": "bcust-1",
        "provider_customer_id_ciphertext": ciphertext,
        "customer_provider_ref_key_id": key_id,
    }


@pytest.mark.parametrize("stripe_status", STRIPE_ENDED)
@pytest.mark.parametrize("previous", HOLDING)
@pytest.mark.asyncio
async def test_worker_queues_a_user_resync_when_a_subscription_job_stores_it_as_ended(monkeypatch, previous, stripe_status):
    """The repair of a subscription stuck in `incomplete` runs through here."""

    config = _config()
    db = _Db(context=_subscription_context(config, stored_status=previous))
    client = _FakeStripe(subscription=_subscription("sub_test_first", stripe_status, created=100))
    worker, _ = _worker(monkeypatch, client=client, db=db, config=config)

    item = await worker._process_claimed_job(_job_row("subscription", subscription_id="bsubrow-1"))

    assert (item.status, item.reason) == ("completed", "facts_written"), item
    [observed] = db.observed
    assert observed["subscription_id"] == "bsubrow-1" and observed["normalized_status"] == "canceled"
    [job] = db.jobs
    assert job["job_type"] == "webhook_resync"
    assert (job["user_id"], job["billing_group_id"]) == ("usr-1", "bg-1")
    assert job["subscription_id"] is None and job["purchase_id"] is None and job["customer_id"] is None
    assert job["project_id"] is None
    assert (job["priority"], job["source"]) == (3, "scheduled")
    assert job["sanitized_metadata"] == {"reason": "subscription_ended", "billing_group_id": "bg-1"}
    # The same key the webhook uses, so a job queued by both for one user is one job.
    assert job["dedupe_key_hmac"] == _user_resync_key()


@pytest.mark.asyncio
async def test_worker_takes_the_previous_status_from_the_row_the_stripe_id_matches(monkeypatch):
    config = _config()
    db = _Db(
        context={**_subscription_context(config, stored_status=None), "subscription_id": None},
        lookup={
            "matched_by": "subscription",
            "user_id": "usr-1",
            "billing_group_id": "bg-1",
            "customer_id": "bcustrow-1",
            "subscription_id": "bsubrow-1",
            "subscription_ref": "bsub-first",
            "subscription_status": "past_due",
        },
    )
    client = _FakeStripe(subscription=_subscription("sub_test_first", "canceled", created=100))
    worker, _ = _worker(monkeypatch, client=client, db=db, config=config)

    item = await worker._process_claimed_job(_job_row("subscription", subscription_id="bsubrow-1"))

    assert item.status == "completed", item
    assert [job["sanitized_metadata"]["reason"] for job in db.jobs] == ["subscription_ended"]


@pytest.mark.asyncio
async def test_job_that_listed_the_customers_subscriptions_queues_nothing(monkeypatch):
    """It already chose among all of them. Queueing here would make the job queue itself."""

    config = _config()
    db = _Db(
        context=_customer_context(config),
        lookup={
            "matched_by": "subscription",
            "user_id": "usr-1",
            "billing_group_id": "bg-1",
            "customer_id": "bcustrow-1",
            "subscription_id": "bsubrow-1",
            "subscription_ref": "bsub-first",
            "subscription_status": "incomplete",
        },
    )
    # The only subscription the customer has is over.
    client = _FakeStripe(subscriptions=[_subscription("sub_test_first", "incomplete_expired", created=100)])
    worker, _ = _worker(monkeypatch, client=client, db=db, config=config)

    item = await worker._process_claimed_job(_job_row("webhook_resync"))

    assert (item.status, item.reason) == ("completed", "facts_written"), item
    assert client.calls == [("list_customer_subscriptions", "cus_test_fixture_project_001")]
    assert [row["normalized_status"] for row in db.observed] == ["canceled"]
    assert db.jobs == []


@pytest.mark.parametrize(
    ("previous", "stripe_status"),
    [("canceled", "canceled"), ("former", "incomplete_expired"), (None, "canceled"), ("incomplete", "active"), ("active", "past_due")],
)
@pytest.mark.asyncio
async def test_worker_queues_nothing_when_the_write_frees_no_place(monkeypatch, previous, stripe_status):
    config = _config()
    db = _Db(context=_subscription_context(config, stored_status=previous))
    client = _FakeStripe(subscription=_subscription("sub_test_first", stripe_status, created=100))
    worker, _ = _worker(monkeypatch, client=client, db=db, config=config)

    item = await worker._process_claimed_job(_job_row("subscription", subscription_id="bsubrow-1"))

    assert item.status == "completed", item
    assert len(db.observed) == 1 and db.jobs == []


@pytest.mark.asyncio
async def test_worker_read_the_database_discarded_queues_nothing(monkeypatch):
    config = _config()
    db = _Db(context=_subscription_context(config, stored_status="active"))
    db.applied = 0
    client = _FakeStripe(subscription=_subscription("sub_test_first", "canceled", created=100))
    worker, _ = _worker(monkeypatch, client=client, db=db, config=config)

    item = await worker._process_claimed_job(_job_row("subscription", subscription_id="bsubrow-1"))

    assert (item.status, item.reason) == ("completed", "stale_observation_discarded"), item
    assert db.jobs == []


@pytest.mark.asyncio
async def test_worker_job_completes_when_the_user_resync_cannot_be_queued(monkeypatch, caplog):
    """What the job read is stored. Retrying it would read the same and queue nothing: it is no longer a change."""

    config = _config()
    db = _Db(context=_subscription_context(config, stored_status="incomplete"))
    db.fail_enqueue = _database_down()
    client = _FakeStripe(subscription=_subscription("sub_test_first", "incomplete_expired", created=100))
    worker, invalidated = _worker(monkeypatch, client=client, db=db, config=config)

    with caplog.at_level(logging.WARNING, logger="src.workers.billing_sync_worker"):
        item = await worker._process_claimed_job(_job_row("subscription", subscription_id="bsubrow-1"))

    assert (item.status, item.reason) == ("completed", "facts_written"), item
    assert [row["normalized_status"] for row in db.observed] == ["canceled"]
    assert invalidated == ["usr-1"]
    assert db.jobs == []
    assert "was not queued: DatabaseError" in caplog.text
