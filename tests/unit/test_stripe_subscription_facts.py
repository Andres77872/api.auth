"""The one writer of subscription facts, shared by the Stripe webhook and the sync worker.

Both used to build the row on their own, from different inputs: the webhook from the event,
the worker from the object read from Stripe. Now both hand a Subscription object read from
the API to `write_subscription_fact`, so the same object gives the same row.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pymysql
import pytest

from src.Util import auth_constants as constants
from src.Util.billing.config import load_billing_config
from src.Util.billing.security import hmac_provider_ref
from src.Util.db_error_wrapper import handle_db_operation, is_deadlock
from src.Util.error_handler import DatabaseError
from src.Util.stripe import subscription_facts


WEBHOOK_ROOT = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "stripe" / "webhooks"
READ_STARTED = datetime(2030, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
# What differs between two writes of one object by design: who triggered the read, fresh row
# ids, and the ciphertext of the Stripe id, which Fernet salts (its HMAC is the stable identity).
CALLER_FIELDS = {
    "snapshot_id", "history_id", "current_id", "sync_source", "reason", "safe_metadata",
    "provider_subscription_id_ciphertext",
}


def _subscription(**changes: Any) -> dict[str, Any]:
    event = json.loads((WEBHOOK_ROOT / "customer_subscription_updated.json").read_text(encoding="utf-8"))
    subscription = copy.deepcopy(event["data"]["object"])
    subscription.update(changes)
    return subscription


class _Db:
    def __init__(self, result: dict[str, Any] | None = None):
        self.rows: list[dict[str, Any]] = []
        self.result = result

    def observe_subscription(self, **kwargs):
        self.rows.append(kwargs)
        return self.result if self.result is not None else {"subscription_id": kwargs["subscription_id"], "applied": 1}


async def _write(db: _Db, subscription: dict[str, Any], **overrides: Any) -> subscription_facts.SubscriptionFactWrite:
    arguments: dict[str, Any] = {
        "subscription": subscription,
        "observe_subscription": db.observe_subscription,
        "config": load_billing_config(),
        "user_id": "usr-1",
        "billing_group_id": "bg-1",
        "customer_id": "bcustrow-1",
        "observed_at": READ_STARTED,
        "sync_source": "webhook",
        "reason": "subscription_updated",
    }
    arguments.update(overrides)
    return await subscription_facts.write_subscription_fact(**arguments)


@pytest.mark.asyncio
async def test_same_object_gives_the_same_row_for_the_webhook_and_the_worker():
    subscription = _subscription(status="past_due", cancel_at_period_end=True)
    known_row = {"subscription_id": "bsubrow-1", "subscription_ref": "bsub-stored", "plan_code": "plus"}
    db = _Db()

    await _write(db, subscription, known_row=known_row, sync_source="webhook", reason="invoice_payment_failed",
                 safe_metadata={"event_type": "invoice.payment_failed"})
    await _write(db, subscription, known_row=known_row, sync_source="api_pull", reason="source_of_truth_resync",
                 safe_metadata={"sync_job_type": "subscription"})

    from_webhook, from_worker = ({key: value for key, value in row.items() if key not in CALLER_FIELDS} for row in db.rows)
    assert from_webhook == from_worker
    assert from_webhook["normalized_status"] == "past_due" and from_webhook["cancel_at_period_end"] is True


@pytest.mark.asyncio
async def test_row_is_built_from_the_object_stripe_returned():
    config = load_billing_config()
    db = _Db()

    written = await _write(db, _subscription(status="trialing", trial_end=1893542400))

    [row] = db.rows
    assert written == subscription_facts.SubscriptionFactWrite(subscription_id=row["subscription_id"], applied=True, status="trialing")
    assert row["normalized_status"] == "trialing"
    assert row["trial_end"] == datetime(2030, 1, 2, tzinfo=timezone.utc)
    assert row["current_period_end"] == datetime(2030, 2, 1, tzinfo=timezone.utc)
    assert row["cancel_at_period_end"] is False
    assert row["observed_at"] == READ_STARTED
    assert row["is_complete"] is True and row["requires_resync"] is False
    assert row["provider_subscription_id_hmac"] == hmac_provider_ref(
        provider="stripe", kind="subscription_id", raw_id="sub_test_fixture_magic_worlds_001", secret=config.id_hmac_secret
    )
    assert row["provider_subscription_id_ciphertext"] and b"sub_test" not in bytes(row["provider_subscription_id_ciphertext"])
    assert row["subscription_ref"] == "bsub-b2dbca0a1198e8051126c02b578465c4"  # from the subscription's metadata
    assert row["plan_code"] == "magic_worlds_plus" and row["tier_code"] == "artisan"


@pytest.mark.asyncio
async def test_plan_labels_come_from_metadata_then_the_stored_row_then_the_catalog():
    known_row = {"subscription_id": "bsubrow-1", "subscription_ref": "bsub-stored", "plan_code": "stored_plan", "tier_code": "stored_tier"}
    catalog = {"catalog_plan_code": "catalog_plan", "catalog_tier_code": "catalog_tier", "catalog_tier_name": "Catalog tier"}
    unlabeled = _subscription(metadata={})
    db = _Db()

    await _write(db, _subscription(), known_row=known_row, catalog=catalog)
    await _write(db, unlabeled, known_row=known_row, catalog=catalog)
    await _write(db, unlabeled, known_row={"plan_code": "free"}, catalog=catalog)
    await _write(db, unlabeled)

    with_metadata, with_row, with_catalog, with_nothing = db.rows
    assert (with_metadata["plan_code"], with_metadata["tier_code"]) == ("magic_worlds_plus", "artisan")
    assert (with_row["plan_code"], with_row["tier_code"]) == ("stored_plan", "stored_tier")
    # `free` is what a row without a plan holds; it is not a label to keep.
    assert (with_catalog["plan_code"], with_catalog["tier_code"], with_catalog["tier_name"]) == ("catalog_plan", "catalog_tier", "Catalog tier")
    assert with_nothing["plan_code"] is None and with_nothing["tier_code"] is None


@pytest.mark.asyncio
async def test_stored_row_keeps_its_id_and_ref_and_a_new_subscription_gets_new_ones():
    db = _Db()

    await _write(db, _subscription(), known_row={"subscription_id": "bsubrow-1", "subscription_ref": "bsub-stored"})
    await _write(db, _subscription(metadata={}))

    stored, new = db.rows
    assert (stored["subscription_id"], stored["subscription_ref"]) == ("bsubrow-1", "bsub-stored")
    assert new["subscription_id"].startswith("bsubrow-") and new["subscription_ref"].startswith("bsub-")
    assert new["subscription_id"] != "bsubrow-1"


@pytest.mark.asyncio
async def test_read_older_than_the_stored_one_is_reported_not_raised():
    db = _Db(result={"subscription_id": "bsubrow-stored", "status": "canceled", "applied": 0})

    written = await _write(db, _subscription(status="active"))

    assert written.applied is False
    assert written.subscription_id == "bsubrow-stored"


@pytest.mark.asyncio
async def test_result_of_a_procedure_without_applied_counts_as_written():
    """The procedure deployed before this change returns no `applied` column."""

    db = _Db(result={"subscription_id": "bsubrow-1"})

    assert (await _write(db, _subscription())).applied is True


@pytest.mark.asyncio
async def test_failed_write_raises_what_the_database_raised():
    def _down(**_kwargs):
        raise RuntimeError("db down")

    with pytest.raises(RuntimeError, match="db down"):
        await _write(_Db(), _subscription(), observe_subscription=_down)


def _deadlock() -> DatabaseError:
    """What the database layer raises for the transaction MySQL rolled back to break a deadlock."""

    def _victim():
        raise pymysql.OperationalError(1213, "Deadlock found when trying to get lock; try restarting transaction")

    with pytest.raises(DatabaseError) as raised:
        handle_db_operation(_victim, error_context="observe_subscription")
    return raised.value


class _DeadlockingDb(_Db):
    """Loses the first `deadlocks` writes to a deadlock, then stores the row."""

    def __init__(self, deadlocks: int):
        super().__init__()
        self.deadlocks = deadlocks
        self.attempts: list[dict[str, Any]] = []

    def observe_subscription(self, **kwargs):
        self.attempts.append(kwargs)
        if len(self.attempts) <= self.deadlocks:
            raise _deadlock()
        return super().observe_subscription(**kwargs)


@pytest.fixture
def no_wait(monkeypatch):
    waits: list[float] = []

    async def _sleep(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setattr(subscription_facts.asyncio, "sleep", _sleep)
    return waits


@pytest.mark.asyncio
async def test_write_that_lost_a_deadlock_is_run_again_with_the_same_row(no_wait):
    db = _DeadlockingDb(deadlocks=1)

    written = await _write(db, _subscription(status="canceled"))

    assert written.applied is True and written.status == "canceled"
    first, second = db.attempts
    assert first == second, "the retry must not mint new row ids or a new read time"
    assert len(db.rows) == 1
    [wait] = no_wait
    delay = constants.BILLING_SUBSCRIPTION_WRITE_RETRY_DELAY_SECONDS
    assert delay <= wait <= 2 * delay


@pytest.mark.asyncio
async def test_write_that_keeps_losing_deadlocks_is_reported_after_the_last_attempt(no_wait):
    db = _DeadlockingDb(deadlocks=99)

    with pytest.raises(DatabaseError) as raised:
        await _write(db, _subscription())

    assert is_deadlock(raised.value)
    assert len(db.attempts) == constants.BILLING_SUBSCRIPTION_WRITE_MAX_ATTEMPTS == 3
    delay = constants.BILLING_SUBSCRIPTION_WRITE_RETRY_DELAY_SECONDS
    first_wait, second_wait = no_wait  # between attempts, none after the last
    assert delay <= first_wait <= 2 * delay and 2 * delay <= second_wait <= 4 * delay
    assert db.rows == []


@pytest.mark.asyncio
async def test_only_a_deadlock_is_run_again(no_wait):
    calls: list[int] = []

    def _down(**_kwargs):
        calls.append(1)
        raise DatabaseError(message="Database connection error", details={"mysql_error_code": 2003})

    with pytest.raises(DatabaseError):
        await _write(_Db(), _subscription(), observe_subscription=_down)

    assert len(calls) == 1 and no_wait == []


def test_deadlock_is_recognized_in_the_driver_error_and_in_the_wrapped_one():
    assert is_deadlock(pymysql.OperationalError(1213, "Deadlock found"))
    assert is_deadlock(_deadlock())
    assert not is_deadlock(pymysql.OperationalError(1205, "Lock wait timeout exceeded"))
    assert not is_deadlock(pymysql.OperationalError(1644, "Billing subscription ownership conflict"))
    assert not is_deadlock(RuntimeError("db down"))


@pytest.mark.asyncio
async def test_async_database_seam_is_awaited():
    rows: list[dict[str, Any]] = []

    async def _observe(**kwargs):
        rows.append(kwargs)
        return {"subscription_id": kwargs["subscription_id"], "applied": 1}

    written = await _write(_Db(), _subscription(), observe_subscription=_observe)

    assert written.applied is True and len(rows) == 1


@pytest.mark.asyncio
async def test_contradicting_plan_evidence_is_stored_as_unknown_and_incomplete():
    subscription = _subscription()
    subscription["metadata"]["plan_code"] = "magic_worlds_plus"
    subscription["items"]["data"][0]["price"]["lookup_key"] = "different_product_evidence"
    db = _Db()

    written = await _write(db, subscription)

    [row] = db.rows
    assert written.status == "unknown" and row["normalized_status"] == "unknown"
    assert row["is_complete"] is False and row["requires_resync"] is True


@pytest.mark.asyncio
async def test_payload_hash_identifies_the_object_not_its_key_order():
    subscription = _subscription()
    reordered = dict(reversed(list(subscription.items())))
    db = _Db()

    await _write(db, subscription)
    await _write(db, reordered)
    await _write(db, _subscription(status="canceled"))

    same, same_reordered, changed = (row["payload_hash"] for row in db.rows)
    assert same == same_reordered and len(same) == 32
    assert changed != same


def test_read_start_is_utc_in_whole_seconds():
    """`last_synced_at` keeps whole seconds; a fraction would compare unequal to itself once stored."""

    started = subscription_facts.read_started_at()

    assert started.tzinfo is timezone.utc and started.microsecond == 0
    assert abs((datetime.now(timezone.utc) - started).total_seconds()) < 2


@pytest.mark.parametrize(
    ("value", "expected"),
    [("sub_1", "sub_1"), ({"id": "sub_2", "object": "subscription"}, "sub_2"), ("  ", None), (None, None), ({}, None)],
)
def test_stripe_reference_is_an_id_or_the_expanded_object(value: Any, expected: str | None):
    assert subscription_facts.stripe_id(value) == expected


# --------------------------------------------------------------------------- a subscription that ends frees the user's place


def _written(status: str, *, applied: bool = True) -> subscription_facts.SubscriptionFactWrite:
    return subscription_facts.SubscriptionFactWrite(subscription_id="bsubrow-1", applied=applied, status=status)


@pytest.mark.parametrize("previous", ["pending", "incomplete", "trialing", "active", "past_due", "unpaid", "paused", "stale", "unknown"])
@pytest.mark.parametrize("ended", ["canceled", "former", "free"])
def test_subscription_that_was_holding_the_place_and_ended_released_it(previous: str, ended: str):
    assert subscription_facts.released_the_slot(_written(ended), previous_status=previous) is True
    assert subscription_facts.released_the_slot(_written(ended), previous_status=f" {previous.upper()} ") is True


@pytest.mark.parametrize(
    ("previous", "stored"),
    [
        # Still holding it.
        ("incomplete", "active"),
        ("active", "past_due"),
        ("active", "unknown"),
        # It had already ended: this write repeats what is stored.
        ("canceled", "canceled"),
        ("former", "canceled"),
        # First stored already ended: it never held the place.
        (None, "canceled"),
        ("", "canceled"),
        # Ended before, live again.
        ("canceled", "active"),
    ],
)
def test_write_that_freed_nothing_released_nothing(previous: Any, stored: str):
    assert subscription_facts.released_the_slot(_written(stored), previous_status=previous) is False


def test_read_the_database_discarded_released_nothing():
    """An older read was not stored, so the row still says what it said."""

    assert subscription_facts.released_the_slot(_written("canceled", applied=False), previous_status="active") is False
