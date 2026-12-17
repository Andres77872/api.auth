"""Whether a user's next subscription can be stored after an unpaid one ended, on disposable MySQL.

`billing_subscriptions` holds one live subscription per user and billing group, and an
`incomplete` one counts as live. Stripe ends a subscription whose first payment was not
made as `incomplete_expired`. That status used to be stored as `incomplete`, so the row
kept the slot for good and every later subscription of the user was refused.

Three things are checked against the real procedures, which doubles cannot show:

- an `incomplete_expired` subscription is stored as `canceled` and leaves the slot;
- the status the Checkout route reads to refuse a second subscription;
- the repair script: the jobs it queues, run by the real worker with a stand-in for
  Stripe, turn a row stuck before the fix into the state Stripe holds;
- a subscription paid while the slot was taken: its own event is refused and queues
  nothing, and it is stored once the subscription that held the slot ends, by the
  user-level job the webhook or the worker queues at that moment.
"""
from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from scripts.migrations import billing_stuck_subscriptions as repair
from src.routes import internal_billing
from src.Util.billing import sync as billing_sync
from src.Util.billing.config import load_billing_config
from src.Util.billing.security import provider_ref_evidence
from src.Util.db import db_billing
from src.Util.error_handler import ConflictError
from src.Util.stripe.client import StripeAPIError
from src.workers.billing_sync_worker import BillingSyncWorker
from tests.integration.conftest import _REAL_DB_CONFIG
from tests.integration.test_billing_real_db import _real_db
from tests.integration.test_billing_scope_real_db import _customer, _id, scopes  # noqa: F401  (scopes is a fixture)
from tests.integration.test_billing_subscription_read_order_real_db import (  # noqa: F401  (webhook is a fixture)
    T0,
    _seconds,
    _stripe_object,
    _store,
    webhook,
)

pytestmark = pytest.mark.real_db


@pytest.fixture(autouse=True)
def group_sync_on(scopes):  # noqa: F811
    """Each group runs its own jobs: active credentials and `sync_enabled` on, as set from the panel."""

    with _real_db():
        for scope in scopes:
            db_billing.set_billing_group_credentials(
                id=scope["group"], stripe_account_label="acct", stripe_account_fingerprint="acctfp000001",
                stripe_secret_key_ciphertext=b"ct-secret", stripe_secret_key_hmac=os.urandom(32),
                stripe_secret_key_fingerprint="skfp00000001", stripe_webhook_secret_ciphertext=None,
                stripe_webhook_secret_hmac=None, stripe_webhook_secret_fingerprint=None,
                stripe_portal_configuration_id_ciphertext=None, credential_key_id="k1",
            )
            row = db_billing.set_billing_group_sync_enabled(id=scope["group"], sync_enabled=True)
            assert row["sync_enabled"], "the group's jobs would be closed without running"


@pytest.fixture
def user(scopes):  # noqa: F811
    """A user with a Stripe customer whose id is stored encrypted, as the API stores it."""

    scope = scopes[0]
    stripe_customer_id = _id("cus")
    evidence = provider_ref_evidence(stripe_customer_id, kind="customer_id", config=load_billing_config())
    customer = _customer(scope, provider_customer_id_ciphertext=evidence["ciphertext"],
                         provider_customer_id_hmac=evidence["hmac"],
                         provider_customer_id_fingerprint=evidence["fingerprint"], provider_ref_key_id=evidence["key_id"])
    return SimpleNamespace(scope=scope, customer=customer, stripe_customer_id=stripe_customer_id)


def _subscription_of(user, **changes) -> dict:
    return _stripe_object(user.scope, customer=user.stripe_customer_id, **changes)


def _rows(conn, user) -> dict[str, dict]:
    """Every subscription row of the user's billing group, by row id."""

    conn.rollback()  # leave any open snapshot so rows another connection committed are visible
    with conn.cursor() as cur:
        cur.execute(
            """SELECT id, status, plan_code, subscription_ref, active_user_group_provider AS slot
               FROM billing_subscriptions WHERE billing_group_id = %s""",
            (user.scope["group"],),
        )
        return {row["id"]: row for row in cur.fetchall()}


def _plan(user) -> dict:
    """What a consumer reads from the billing status route."""

    with _real_db():
        row = db_billing.get_current_by_user_project(
            user_hash=user.scope["user"]["user_hash"], project_hash=user.scope["project"]["project_hash"], provider="stripe"
        )
    return {"status": row["status"], "plan_code": row["plan_code"], "subscription_ref": row["subscription_ref"]}


def _holds_a_subscription(user) -> bool:
    """The question the Checkout route asks before it creates a subscription Checkout."""

    with _real_db():
        return asyncio.run(internal_billing._user_holds_a_subscription(
            user_hash=user.scope["user"]["user_hash"], project_hash=user.scope["project"]["project_hash"], provider="stripe"
        ))


# --------------------------------------------------------------------------- the slot


def test_subscription_that_expired_unpaid_is_stored_as_canceled_and_leaves_the_slot(user, real_db_conn):
    unpaid = _subscription_of(user, status="incomplete")
    with _real_db():
        first = _store(user.scope, user.customer, unpaid, read_started=T0)
    assert _rows(real_db_conn, user)[first.subscription_id]["slot"] is not None, "an incomplete subscription holds the slot"

    with _real_db():
        expired = _store(user.scope, user.customer, {**unpaid, "status": "incomplete_expired"},
                         read_started=_seconds(60), known_row={"subscription_id": first.subscription_id})

    assert expired.applied is True and expired.subscription_id == first.subscription_id
    row = _rows(real_db_conn, user)[first.subscription_id]
    assert (row["status"], row["plan_code"], row["slot"]) == ("canceled", "free", None)
    assert _plan(user)["status"] == "canceled" and _plan(user)["plan_code"] == "free"


def test_next_subscription_is_stored_after_the_first_one_expired_unpaid(user, real_db_conn):
    """The user's card failed, the Checkout expired, and they subscribed again a day later."""

    unpaid = _subscription_of(user, status="incomplete")
    paid = _subscription_of(user, status="active")
    with _real_db():
        first = _store(user.scope, user.customer, unpaid, read_started=T0)
        _store(user.scope, user.customer, {**unpaid, "status": "incomplete_expired"},
               read_started=_seconds(60), known_row={"subscription_id": first.subscription_id})

        second = _store(user.scope, user.customer, paid, read_started=_seconds(120))

    assert second.applied is True and second.subscription_id != first.subscription_id
    rows = _rows(real_db_conn, user)
    assert {row["status"] for row in rows.values()} == {"canceled", "active"}
    assert rows[second.subscription_id]["slot"] is not None
    assert _plan(user) == {"status": "active", "plan_code": "plus",
                           "subscription_ref": paid["metadata"]["api_auth_subscription_ref"]}


def test_second_subscription_is_still_refused_while_the_first_holds_the_slot(user, real_db_conn):
    """What happened for good before the fix, and still happens during Stripe's 23 hours."""

    with _real_db():
        first = _store(user.scope, user.customer, _subscription_of(user, status="incomplete"), read_started=T0)

        with pytest.raises(ConflictError):
            _store(user.scope, user.customer, _subscription_of(user, status="active"), read_started=_seconds(120))

    assert list(_rows(real_db_conn, user)) == [first.subscription_id]
    assert _plan(user)["status"] == "incomplete"


# --------------------------------------------------------------------------- what the Checkout route reads


def test_checkout_question_follows_the_stored_subscription(user):
    """`incomplete` and `canceled` let a new Checkout through; a subscription being billed does not."""

    assert _holds_a_subscription(user) is False, "a user with no billing row"
    subscription = _subscription_of(user, status="incomplete")
    with _real_db():
        first = _store(user.scope, user.customer, subscription, read_started=T0)
    row = {"subscription_id": first.subscription_id}
    assert _holds_a_subscription(user) is False, "the first payment has not been made"

    answers = {}
    for step, status in enumerate(("active", "past_due", "unpaid", "paused", "trialing", "canceled"), start=1):
        with _real_db():
            _store(user.scope, user.customer, {**subscription, "status": status}, read_started=_seconds(step), known_row=row)
        answers[status] = _holds_a_subscription(user)

    assert answers == {"active": True, "past_due": True, "unpaid": True, "paused": True, "trialing": True, "canceled": False}


# --------------------------------------------------------------------------- the repair of rows stuck before the fix


class _Stripe:
    """What Stripe holds for one customer, read the way the worker reads it."""

    def __init__(self, *subscriptions: dict) -> None:
        self.subscriptions = {item["id"]: item for item in subscriptions}
        self.calls: list[str] = []
        self.unavailable_for: set[str] = set()

    def retrieve_subscription(self, subscription_id: str) -> dict:
        self.calls.append(f"retrieve:{subscription_id}")
        if subscription_id in self.unavailable_for:
            raise StripeAPIError(status_code=503)
        return dict(self.subscriptions[subscription_id])

    def list_customer_subscriptions(self, customer_id: str) -> list[dict]:
        self.calls.append(f"list:{customer_id}")
        return [dict(item) for item in self.subscriptions.values() if item["customer"] == customer_id]


def _stuck_row(user, real_db_conn, *, days_old: int = 2) -> tuple[dict, str]:
    """A row as the old code left it: `incomplete`, created and last read days ago.

    The read time is a real past moment, not the fixed future date the other tests use:
    the worker stamps its read with the clock, and a read older than the stored one is
    discarded.
    """

    subscription = _subscription_of(user, status="incomplete", created=1_000)
    with _real_db():
        stored = _store(user.scope, user.customer, subscription,
                        read_started=datetime.now(timezone.utc) - timedelta(days=days_old))
    with real_db_conn.cursor() as cur:
        cur.execute("UPDATE billing_subscriptions SET created_at = NOW() - INTERVAL %s DAY WHERE id = %s",
                    (days_old, stored.subscription_id))
    real_db_conn.commit()
    return subscription, stored.subscription_id


def _find(real_db_conn, user) -> list[dict]:
    real_db_conn.rollback()
    return repair.find_stuck(real_db_conn, min_age_hours=24, billing_group_id=user.scope["group"], limit=10)


def _queue(real_db_conn, user, *, delay_minutes: int = 0) -> list[str]:
    [row] = _find(real_db_conn, user)
    return repair.queue_repair(real_db_conn, row, secret=load_billing_config().id_hmac_secret,
                               resync_delay_minutes=delay_minutes)


def _jobs(real_db_conn, user) -> list[dict]:
    real_db_conn.rollback()
    with real_db_conn.cursor() as cur:
        cur.execute(
            """SELECT job_type, status, priority, subscription_id, last_error_redacted, not_before > NOW() AS waiting,
                      source, JSON_UNQUOTE(JSON_EXTRACT(sanitized_metadata, '$.reason')) AS reason
               FROM billing_sync_jobs WHERE billing_group_id = %s ORDER BY priority, created_at, job_type""",
            (user.scope["group"],),
        )
        return list(cur.fetchall())


async def _worker_pass(stripe: _Stripe) -> None:
    """One pass of the real worker over every job that is due, with `stripe` in place of the API."""

    config = load_billing_config(env={**os.environ, "BILLING_ENABLED": "true"})
    worker = BillingSyncWorker(client=stripe, db_module=db_billing, config=config, redis=MagicMock())
    with _real_db():
        await worker.process_queued_jobs(limit=100)


def _run_worker(stripe: _Stripe) -> None:
    asyncio.run(_worker_pass(stripe))


def _make_due(real_db_conn, user) -> None:
    """Let the time a retry waits pass for the user's jobs."""

    with real_db_conn.cursor() as cur:
        cur.execute("UPDATE billing_sync_jobs SET not_before = NOW() WHERE billing_group_id = %s AND status = 'retry'",
                    (user.scope["group"],))
    real_db_conn.commit()


def test_repair_lists_only_rows_older_than_a_day_that_are_still_unpaid(user, scopes, real_db_conn):  # noqa: F811
    _, stuck_id = _stuck_row(user, real_db_conn)
    other = SimpleNamespace(scope=scopes[1], customer=_customer(scopes[1]), stripe_customer_id=_id("cus"))
    with _real_db():
        recent = _store(other.scope, other.customer, _subscription_of(other, status="incomplete"), read_started=T0)

    [found] = _find(real_db_conn, user)
    assert (found["subscription_id"], found["status"], found["has_stripe_id"]) == (stuck_id, "incomplete", 1)
    assert found["user_id"] == user.scope["user"]["id"] and found["customer_id"] == user.customer["customer_id"]
    # Created a moment ago: Stripe can still take its first payment.
    assert _find(real_db_conn, other) == []

    everywhere = repair.find_stuck(real_db_conn, min_age_hours=24, billing_group_id=None, limit=1000)
    assert stuck_id in {row["subscription_id"] for row in everywhere}
    assert recent.subscription_id not in {row["subscription_id"] for row in everywhere}


def test_repair_queues_two_jobs_and_queues_nothing_more_when_run_again(user, real_db_conn):
    _, stuck_id = _stuck_row(user, real_db_conn)

    assert _queue(real_db_conn, user, delay_minutes=15) == ["subscription", "user_resync"]
    assert _queue(real_db_conn, user, delay_minutes=15) == ["subscription", "user_resync"]

    jobs = _jobs(real_db_conn, user)
    assert [(job["job_type"], job["status"], job["subscription_id"], job["waiting"]) for job in jobs] == [
        ("subscription", "pending", stuck_id, 0),
        ("webhook_resync", "pending", None, 1),
    ]
    assert _rows(real_db_conn, user)[stuck_id]["status"] == "incomplete", "queuing does not edit the row"


def test_repair_registers_the_subscription_the_user_paid_for_while_the_slot_was_taken(user, real_db_conn):
    """The case behind the finding: charged every month, plan `free`."""

    expired, stuck_id = _stuck_row(user, real_db_conn)
    paid = _subscription_of(user, status="active", created=2_000)
    stripe = _Stripe({**expired, "status": "incomplete_expired"}, paid)
    assert _plan(user)["status"] == "incomplete"

    _queue(real_db_conn, user)
    _run_worker(stripe)

    assert stripe.calls == [f"retrieve:{expired['id']}", f"list:{user.stripe_customer_id}"]
    # Storing the row as ended made the worker queue its own user-level job as well. It was
    # queued during this pass, so it waits for the next one.
    assert [(job["job_type"], job["status"], job["reason"]) for job in _jobs(real_db_conn, user)] == [
        ("webhook_resync", "pending", "subscription_ended"),
        ("subscription", "completed", "stuck_subscription_repair"),
        ("webhook_resync", "completed", "stuck_subscription_repair"),
    ]
    rows = _rows(real_db_conn, user)
    assert rows[stuck_id]["status"] == "canceled" and rows[stuck_id]["slot"] is None
    [new_row] = [row for row_id, row in rows.items() if row_id != stuck_id]
    assert (new_row["status"], new_row["plan_code"]) == ("active", "plus")
    active_plan = {"status": "active", "plan_code": "plus", "subscription_ref": paid["metadata"]["api_auth_subscription_ref"]}
    assert _plan(user) == active_plan
    assert _find(real_db_conn, user) == []
    assert _holds_a_subscription(user) is True

    # The job left over lists the customer once more and finds nothing to change.
    _run_worker(stripe)

    assert stripe.calls[2:] == [f"list:{user.stripe_customer_id}"]
    assert [job["status"] for job in _jobs(real_db_conn, user)] == ["completed"] * 3
    assert _rows(real_db_conn, user) == rows and _plan(user) == active_plan


def test_repair_closes_the_row_of_a_user_who_never_subscribed_again(user, real_db_conn):
    expired, stuck_id = _stuck_row(user, real_db_conn)
    stripe = _Stripe({**expired, "status": "incomplete_expired"})

    _queue(real_db_conn, user)
    _run_worker(stripe)

    rows = _rows(real_db_conn, user)
    assert list(rows) == [stuck_id] and (rows[stuck_id]["status"], rows[stuck_id]["slot"]) == ("canceled", None)
    assert _plan(user)["status"] == "canceled" and _plan(user)["plan_code"] == "free"
    assert _find(real_db_conn, user) == []
    assert _holds_a_subscription(user) is False


def test_repair_activates_a_subscription_whose_payment_was_never_recorded(user, real_db_conn):
    """Stripe took the first payment and the event that said so was lost."""

    subscription, stuck_id = _stuck_row(user, real_db_conn)
    stripe = _Stripe({**subscription, "status": "active"})

    _queue(real_db_conn, user)
    _run_worker(stripe)

    rows = _rows(real_db_conn, user)
    assert list(rows) == [stuck_id] and rows[stuck_id]["status"] == "active"
    assert _plan(user)["status"] == "active" and _plan(user)["plan_code"] == "plus"
    assert _find(real_db_conn, user) == []


def test_user_resync_that_runs_before_the_subscription_read_is_retried_and_then_stored(user, real_db_conn):
    """Stripe fails for the first read, so the user-level job finds the slot still taken."""

    expired, stuck_id = _stuck_row(user, real_db_conn)
    paid = _subscription_of(user, status="active", created=2_000)
    stripe = _Stripe({**expired, "status": "incomplete_expired"}, paid)
    stripe.unavailable_for = {expired["id"]}

    _queue(real_db_conn, user)
    _run_worker(stripe)

    jobs = _jobs(real_db_conn, user)
    assert [(job["job_type"], job["status"], job["last_error_redacted"]) for job in jobs] == [
        ("subscription", "retry", "provider_api_failure"),
        ("webhook_resync", "retry", "fact_write_failed"),
    ]
    assert _rows(real_db_conn, user)[stuck_id]["status"] == "incomplete"

    stripe.unavailable_for = set()
    _make_due(real_db_conn, user)
    _run_worker(stripe)

    assert [(job["job_type"], job["status"], job["reason"]) for job in _jobs(real_db_conn, user)] == [
        ("webhook_resync", "pending", "subscription_ended"),  # queued by the worker when it stored the end
        ("subscription", "completed", "stuck_subscription_repair"),
        ("webhook_resync", "completed", "stuck_subscription_repair"),
    ]
    assert _rows(real_db_conn, user)[stuck_id]["status"] == "canceled"
    assert _plan(user)["status"] == "active" and _plan(user)["plan_code"] == "plus"


def test_script_run_from_the_command_line_lists_first_and_queues_only_with_apply(user, real_db_conn, monkeypatch, capsys):
    """The whole script against the real database: its own connection, the real settings, the real procedure."""

    expired, stuck_id = _stuck_row(user, real_db_conn)
    for name, key in (("DB_HOST", "host"), ("DB_PORT", "port"), ("DB_USER", "user"),
                      ("DB_MYSQL_PASSWORD", "password"), ("DB_NAME", "database")):
        monkeypatch.setenv(name, str(_REAL_DB_CONFIG[key]))
    monkeypatch.setenv("BILLING_ENABLED", "true")
    argv = ["--expected-host", str(_REAL_DB_CONFIG["host"]), "--billing-group-id", user.scope["group"]]

    assert repair.main(argv) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["applied"] is False and listed["stuck_subscriptions"] == 1
    assert listed["rows"][0]["subscription_id"] == stuck_id and listed["rows"][0]["has_stripe_id"] is True
    assert _jobs(real_db_conn, user) == [], "listing queues nothing"

    assert repair.main([*argv, "--apply", "--resync-delay-minutes", "0"]) == 0
    printed = capsys.readouterr().out
    applied = json.loads(printed)
    assert applied["queued_jobs"] == {"subscription": 1, "user_resync": 1}
    assert expired["id"] not in printed and user.stripe_customer_id not in printed, "no Stripe id is printed"
    assert [(job["job_type"], job["status"]) for job in _jobs(real_db_conn, user)] == [
        ("subscription", "pending"), ("webhook_resync", "pending")]

    _run_worker(_Stripe({**expired, "status": "incomplete_expired"}))

    assert repair.main(argv) == 0
    assert json.loads(capsys.readouterr().out)["stuck_subscriptions"] == 0



# --------------------------------------------------------------------------- the subscription paid while the slot was taken


def test_subscription_job_that_stores_the_end_queues_the_job_that_registers_the_paid_one(user, real_db_conn):
    """No repair script here: one subscription job, as the webhook queues when it could not store an event."""

    expired, first_id = _stuck_row(user, real_db_conn)
    paid = _subscription_of(user, status="active", created=2_000)
    stripe = _Stripe({**expired, "status": "incomplete_expired"}, paid)
    with _real_db():
        billing_sync.enqueue_sync_job(
            provider="stripe", job_type="subscription", user_id=user.scope["user"]["id"],
            billing_group_id=user.scope["group"], customer_id=user.customer["customer_id"], subscription_id=first_id,
            dedupe_key_hmac=os.urandom(32), priority=3, source="webhook", sanitized_metadata={"reason": "test_event"},
        )

    _run_worker(stripe)

    assert stripe.calls == [f"retrieve:{expired['id']}"]
    assert _rows(real_db_conn, user)[first_id]["status"] == "canceled"
    jobs = {job["reason"]: job for job in _jobs(real_db_conn, user)}
    assert jobs["test_event"]["status"] == "completed"
    queued = jobs["subscription_ended"]
    assert (queued["job_type"], queued["status"], queued["priority"], queued["subscription_id"], queued["source"], queued["waiting"]) == (
        "webhook_resync", "pending", 3, None, "scheduled", 0)
    assert _plan(user)["status"] == "canceled", "the paid subscription is not stored yet"

    _run_worker(stripe)

    assert stripe.calls == [f"retrieve:{expired['id']}", f"list:{user.stripe_customer_id}"]
    # The job that listed the subscriptions stored the paid one and queued nothing more.
    assert sorted((job["job_type"], job["status"]) for job in _jobs(real_db_conn, user)) == [
        ("subscription", "completed"), ("webhook_resync", "completed")]
    assert _plan(user) == {"status": "active", "plan_code": "plus",
                           "subscription_ref": paid["metadata"]["api_auth_subscription_ref"]}
    assert _holds_a_subscription(user) is True


@pytest.mark.asyncio
async def test_subscription_paid_while_the_slot_was_taken_is_stored_when_the_first_one_ends(webhook, real_db_conn, monkeypatch):  # noqa: F811
    """From Stripe's events to the plan a consumer reads: the real route, procedures and worker."""

    user = SimpleNamespace(scope=webhook.scope)
    unpaid = webhook.subscription(status="incomplete", created=1_000)
    paid = webhook.subscription(id=_id("sub"), created=2_000)
    webhook.stripe.set(unpaid)
    webhook.stripe.set(paid)

    assert (await webhook.post("customer.subscription.created", unpaid)).status_code == 200
    [first_id] = _rows(real_db_conn, user)
    assert _plan(user)["status"] == "incomplete"

    # The card failed, so the user subscribed again and paid. The database has no place for
    # this subscription: its event is acknowledged, nothing is stored and nothing is queued.
    refused = await webhook.post("customer.subscription.created", paid)

    assert refused.status_code == 200
    assert webhook.outcomes() == [("failed", "fact_write_rejected"), ("processed", "facts_written")]
    assert list(_rows(real_db_conn, user)) == [first_id]
    assert _jobs(real_db_conn, user) == []
    assert _plan(user)["status"] == "incomplete", "paying, and still without a plan"

    # 23 hours later Stripe ends the unpaid one. The route stores what Stripe holds,
    # whichever event of that subscription brings the news.
    ended = {**unpaid, "status": "incomplete_expired"}
    webhook.stripe.set(ended)
    assert (await webhook.post("customer.subscription.updated", ended)).status_code == 200

    row = _rows(real_db_conn, user)[first_id]
    assert (row["status"], row["slot"]) == ("canceled", None)
    [job] = _jobs(real_db_conn, user)
    assert (job["job_type"], job["status"], job["priority"], job["subscription_id"], job["source"], job["reason"], job["waiting"]) == (
        "webhook_resync", "pending", 3, None, "webhook", "subscription_ended", 0)
    assert _plan(user)["status"] == "canceled", "the paid subscription is not stored yet"

    stripe = _Stripe(ended, paid)
    await _worker_pass(stripe)

    assert stripe.calls == [f"list:{paid['customer']}"]
    assert [(job["job_type"], job["status"]) for job in _jobs(real_db_conn, user)] == [("webhook_resync", "completed")]
    rows = _rows(real_db_conn, user)
    [new_row] = [row for row_id, row in rows.items() if row_id != first_id]
    assert (new_row["status"], new_row["plan_code"]) == ("active", "plus") and new_row["slot"] is not None
    assert rows[first_id]["status"] == "canceled"
    plan = _plan(user)
    assert (plan["status"], plan["plan_code"], plan["subscription_ref"]) == ("active", "plus", new_row["subscription_ref"])

    # From here on the paid subscription has its row, so its own events are stored.
    renewal = await webhook.post("customer.subscription.updated", paid)
    assert renewal.status_code == 200
    assert webhook.outcomes() == [("failed", "fact_write_rejected")] + [("processed", "facts_written")] * 3
    assert len(_jobs(real_db_conn, user)) == 1
