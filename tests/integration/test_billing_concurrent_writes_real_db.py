"""Billing writes running at the same moment, and which rows a write locks, on disposable MySQL.

Every write of a customer, subscription or purchase checks that the rows it touches belong
to the caller. Inside a stored procedure those checks are locking reads. Written as one
query over several keys joined by OR, a check read and locked every row of its table, so
any two writes running at once deadlocked and MySQL rolled one of them back, even for
two different users. Each check now looks rows up by one indexed key at a time, and each
write locks its own row before checking.

Doubles cannot show any of this: it is what InnoDB does with row locks. The tests call
the database layer directly, with nothing in between that runs a failed write again, so a
single deadlock fails them.

Not covered here, because MySQL can still roll one write back in these cases (see the
known gaps in docs/USAGE/stripe-billing/architecture.md):

- two first writes of the same new row;
- first writes of two users whose new rows land next to each other in an index;
- one user's subscription ending at the moment a neighbouring user's becomes live again.
  The unique index that allows one live subscription per user and group makes the two
  wait for each other when their entries are adjacent, which in the two-row tables of
  these tests is always.
"""
from __future__ import annotations

import secrets
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest

from src.Util.db import db_billing
from src.Util.error_handler import ConflictError
from tests.integration.conftest import _get_real_connection
from tests.integration.test_billing_real_db import _real_db
from tests.integration.test_billing_scope_real_db import (  # noqa: F401  (scopes is a fixture)
    _checkout,
    _customer,
    _id,
    _lookup,
    _purchase,
    _subscription,
    scopes,
)
from tests.integration.test_billing_subscription_read_order_real_db import _again, _naive, _stripe_ref

pytestmark = pytest.mark.real_db

ROUNDS = 12  # pairs of writes started together per test; before the fix every pair deadlocked
WAIT_SECONDS = 5  # a write that has to wait for a lock it should not need fails after this
T0 = datetime(2031, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
ACTIVE = dict(normalized_status="active", plan_code="plus", tier_code="plus", tier_name="Plus")
PAST_DUE = dict(normalized_status="past_due", plan_code="plus", tier_code="plus", tier_name="Plus")
_SAME_PURCHASE = (
    "purchase_id",
    "purchase_ref",
    "provider_payment_intent_id_hmac",
    "provider_payment_intent_id_fingerprint",
    "provider_payment_intent_id_ciphertext",
    "provider_charge_id_hmac",
    "provider_charge_id_fingerprint",
    "provider_charge_id_ciphertext",
    "provider_ref_key_id",
)
_SAME_CUSTOMER = ("customer_id", "customer_ref", "provider_customer_id_hmac", "provider_customer_id_fingerprint")


def _seconds(count: int) -> datetime:
    return T0 + timedelta(seconds=count)


def _payment_ref() -> dict:
    """The stored form of a Stripe payment intent id and charge id."""

    payment, charge = secrets.token_bytes(32), secrets.token_bytes(32)
    return dict(
        provider_payment_intent_id_hmac=payment,
        provider_payment_intent_id_fingerprint=payment.hex()[:12],
        provider_payment_intent_id_ciphertext=b"encrypted-payment-ref",
        provider_charge_id_hmac=charge,
        provider_charge_id_fingerprint=charge.hex()[:12],
        provider_charge_id_ciphertext=b"encrypted-charge-ref",
        provider_ref_key_id="test-key",
    )


def _purchase_again(scope, stored: dict, **changes) -> dict:
    """Another write of the purchase `stored`: its row and Stripe ids."""

    return _purchase(scope, **{key: stored[key] for key in _SAME_PURCHASE}, **changes)


def _at_once(*calls):
    """Run the calls from a common start line; return their results, or fail on the first error."""

    barrier = Barrier(len(calls))

    def run(call):
        barrier.wait(timeout=10)
        return call()

    with _real_db(), ThreadPoolExecutor(max_workers=len(calls)) as pool:
        futures = [pool.submit(run, call) for call in calls]
        return [future.result(timeout=60) for future in futures]


@contextmanager
def _row_locked(table: str, row_id: str):
    """Another session holding an exclusive lock on one row, as a write in progress does."""

    assert table in {"billing_customers", "billing_subscriptions", "billing_purchase_events", "users", "projects"}
    holder = _get_real_connection()
    try:
        with holder.cursor() as cur:
            cur.execute(f"SELECT id FROM {table} WHERE id = %s FOR UPDATE", (row_id,))
            assert cur.fetchone() is not None, "the row to lock does not exist"
        yield
    finally:
        holder.rollback()
        holder.close()


def _finishes_while(locks: list[tuple[str, str]], call):
    """Run `call` while other sessions hold `locks`; fail if it waits for any of them."""

    with _real_db(), ThreadPoolExecutor(max_workers=1) as pool:
        held = [_row_locked(table, row_id) for table, row_id in locks]
        for lock in held:
            lock.__enter__()
        try:
            future = pool.submit(call)
            try:
                return future.result(timeout=WAIT_SECONDS)
            except FutureTimeout:
                pytest.fail("the call waited for a row of another user that it has no reason to lock")
        finally:
            for lock in reversed(held):
                lock.__exit__(None, None, None)


def _subscription_row(conn, subscription_id: str) -> dict:
    conn.rollback()  # leave any open snapshot so rows another connection committed are visible
    with conn.cursor() as cur:
        cur.execute("SELECT status, last_synced_at FROM billing_subscriptions WHERE id = %s", (subscription_id,))
        return cur.fetchone()


def _purchase_row(conn, purchase_id: str) -> dict:
    conn.rollback()
    with conn.cursor() as cur:
        cur.execute("SELECT status, quantity FROM billing_purchase_events WHERE id = %s", (purchase_id,))
        return cur.fetchone()


def _count(conn, table: str, column: str, value: str) -> int:
    assert table in {"billing_customers", "billing_purchase_history", "billing_entitlement_history"}
    conn.rollback()
    with conn.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) AS n FROM {table} WHERE {column} = %s", (value,))
        return cur.fetchone()["n"]


@pytest.fixture
def two_subscribers(scopes):  # noqa: F811
    """Two users of different billing groups, each with a customer and a stored active subscription."""

    rows = []
    for index, scope in enumerate(scopes):
        customer = _customer(scope)
        stored = _subscription(scope, customer, observed_at=_seconds(index), **_stripe_ref())
        rows.append((scope, customer, stored))
    return rows


@pytest.fixture
def two_buyers(scopes):  # noqa: F811
    """Two users of different billing groups, each with a stored paid purchase that has its Stripe ids."""

    return [(scope, _purchase(scope, **_payment_ref())) for scope in scopes]


# ---- writes started at the same moment ---------------------------------------------------


def test_two_writes_of_one_stored_subscription_at_once_end_with_the_read_that_started_last(two_subscribers, real_db_conn):
    (scope, customer, stored), _ = two_subscribers

    for round_number in range(ROUNDS):
        earlier, later = _seconds(100 + 2 * round_number), _seconds(101 + 2 * round_number)
        _at_once(
            lambda: _subscription(scope, customer, **_again(stored, observed_at=earlier, **PAST_DUE)),
            lambda: _subscription(scope, customer, **_again(stored, observed_at=later, **ACTIVE)),
        )

        row = _subscription_row(real_db_conn, stored["subscription_id"])
        assert row == {"status": "active", "last_synced_at": _naive(later)}


@pytest.mark.parametrize(
    "first_user, second_user",
    [
        pytest.param((ACTIVE, ACTIVE), (ACTIVE, ACTIVE), id="both_keep_their_status"),
        pytest.param((PAST_DUE, ACTIVE), (ACTIVE, PAST_DUE), id="their_statuses_cross"),
    ],
)
def test_stored_subscriptions_of_two_users_written_at_once_are_both_stored(two_subscribers, real_db_conn, first_user, second_user):
    (scope_a, customer_a, stored_a), (scope_b, customer_b, stored_b) = two_subscribers
    # The second user starts each round in the status the first user is about to take.
    _subscription(scope_b, customer_b, **_again(stored_b, observed_at=_seconds(50), **second_user[1]))

    for round_number in range(ROUNDS):
        moment = _seconds(100 + round_number)
        state_a, state_b = first_user[round_number % 2], second_user[round_number % 2]
        written = _at_once(
            lambda: _subscription(scope_a, customer_a, **_again(stored_a, observed_at=moment, **state_a)),
            lambda: _subscription(scope_b, customer_b, **_again(stored_b, observed_at=moment, **state_b)),
        )

        assert [int(row["applied"]) for row in written] == [1, 1]
        assert _subscription_row(real_db_conn, stored_a["subscription_id"]) == {
            "status": state_a["normalized_status"], "last_synced_at": _naive(moment)}
        assert _subscription_row(real_db_conn, stored_b["subscription_id"]) == {
            "status": state_b["normalized_status"], "last_synced_at": _naive(moment)}


def test_two_deliveries_for_one_subscription_look_it_up_and_write_it_at_once(two_subscribers, real_db_conn):
    """What two webhook deliveries of one subscription do: the lookup, then the write."""

    (scope, customer, stored), _ = two_subscribers

    def deliver(moment, state):
        found = _lookup(scope, subscription_id_hmac=stored["provider_subscription_id_hmac"])
        assert found["subscription_id"] == stored["subscription_id"]
        return _subscription(scope, customer, **_again(stored, observed_at=moment, **state))

    for round_number in range(ROUNDS):
        earlier, later = _seconds(100 + 2 * round_number), _seconds(101 + 2 * round_number)
        _at_once(lambda: deliver(earlier, PAST_DUE), lambda: deliver(later, ACTIVE))

        assert _subscription_row(real_db_conn, stored["subscription_id"]) == {
            "status": "active", "last_synced_at": _naive(later)}


def test_two_writes_of_one_stored_purchase_at_once_are_both_recorded(two_buyers, real_db_conn):
    (scope, stored), _ = two_buyers

    for round_number in range(ROUNDS):
        written = _at_once(
            lambda: _purchase_again(scope, stored, status="paid"),
            lambda: _purchase_again(scope, stored, status="refunded"),
        )

        # A refund is never replaced by the payment it refunds, whichever write lands last.
        assert {row["purchase_status"] for row in written} <= {"paid", "refunded"}
        assert _purchase_row(real_db_conn, stored["purchase_id"])["status"] == "refunded"
        assert _count(real_db_conn, "billing_purchase_history", "purchase_id", stored["purchase_id"]) == 1 + 2 * (round_number + 1)


def test_stored_purchases_of_two_users_written_at_once_are_both_stored(two_buyers, real_db_conn):
    (scope_a, stored_a), (scope_b, stored_b) = two_buyers

    for round_number in range(ROUNDS):
        quantity = 2 + round_number
        written = _at_once(
            lambda: _purchase_again(scope_a, stored_a, quantity=quantity),
            lambda: _purchase_again(scope_b, stored_b, quantity=quantity),
        )

        assert [int(row["applied"]) for row in written] == [1, 1]
        assert _purchase_row(real_db_conn, stored_a["purchase_id"]) == {"status": "paid", "quantity": quantity}
        assert _purchase_row(real_db_conn, stored_b["purchase_id"]) == {"status": "paid", "quantity": quantity}


def test_one_customer_upserted_twice_at_once_stays_one_customer(scopes, real_db_conn):  # noqa: F811
    scope, _ = scopes
    stored = _customer(scope)
    same = {key: stored[key] for key in _SAME_CUSTOMER}

    for _ in range(ROUNDS):
        written = _at_once(lambda: _customer(scope, **same), lambda: _customer(scope, **same))

        assert {row["customer_id"] for row in written} == {stored["customer_id"]}
    assert _count(real_db_conn, "billing_customers", "billing_group_id", scope["group"]) == 1


# ---- a write locks its own rows, not the table -------------------------------------------


def test_a_subscription_write_does_not_wait_for_a_row_another_user_has_locked(two_subscribers):
    (scope_a, customer_a, stored_a), (_, customer_b, stored_b) = two_subscribers
    another_users_rows = [("billing_subscriptions", stored_b["subscription_id"]), ("billing_customers", customer_b["customer_id"])]

    written = _finishes_while(
        another_users_rows,
        lambda: _subscription(scope_a, customer_a, **_again(stored_a, observed_at=_seconds(100), **PAST_DUE)),
    )

    assert (int(written["applied"]), written["status"]) == (1, "past_due")


def test_a_purchase_write_does_not_wait_for_a_row_another_user_has_locked(two_buyers):
    (scope_a, stored_a), (_, stored_b) = two_buyers

    written = _finishes_while(
        [("billing_purchase_events", stored_b["purchase_id"])],
        lambda: _purchase_again(scope_a, stored_a, status="refunded"),
    )

    assert (int(written["applied"]), written["purchase_status"]) == (1, "refunded")


def test_a_first_purchase_does_not_wait_for_a_row_another_user_has_locked(two_buyers):
    (scope_a, _), (_, stored_b) = two_buyers

    written = _finishes_while(
        [("billing_purchase_events", stored_b["purchase_id"])],
        lambda: _purchase(scope_a, **_payment_ref()),
    )

    assert (int(written["applied"]), written["purchase_status"]) == (1, "paid")


def test_a_customer_upsert_does_not_wait_for_a_row_another_user_has_locked(scopes):  # noqa: F811
    scope_a, scope_b = scopes
    stored_a, stored_b = _customer(scope_a), _customer(scope_b)

    written = _finishes_while(
        [("billing_customers", stored_b["customer_id"])],
        lambda: _customer(scope_a, **{key: stored_a[key] for key in _SAME_CUSTOMER}),
    )

    assert written["customer_id"] == stored_a["customer_id"]


@pytest.mark.parametrize("reference", ["subscription_id_hmac", "payment_intent_id_hmac", "charge_id_hmac", "customer_id_hmac"])
def test_an_event_lookup_does_not_wait_for_rows_another_user_has_locked(two_subscribers, reference):
    """The lookup every webhook delivery starts with checks its references with locking reads too."""

    (scope_a, customer_a, subscription_a), (scope_b, customer_b, subscription_b) = two_subscribers
    purchase_a, purchase_b = _purchase(scope_a, **_payment_ref()), _purchase(scope_b, **_payment_ref())
    value, expected = {
        "subscription_id_hmac": (subscription_a["provider_subscription_id_hmac"], ("subscription_id", subscription_a["subscription_id"])),
        "payment_intent_id_hmac": (purchase_a["provider_payment_intent_id_hmac"], ("purchase_id", purchase_a["purchase_id"])),
        "charge_id_hmac": (purchase_a["provider_charge_id_hmac"], ("purchase_id", purchase_a["purchase_id"])),
        "customer_id_hmac": (customer_a["provider_customer_id_hmac"], ("customer_id", customer_a["customer_id"])),
    }[reference]
    another_users_rows = [
        ("billing_subscriptions", subscription_b["subscription_id"]),
        ("billing_purchase_events", purchase_b["purchase_id"]),
        ("billing_customers", customer_b["customer_id"]),
    ]

    found = _finishes_while(another_users_rows, lambda: _lookup(scope_a, **{reference: value}))

    assert found[expected[0]] == expected[1]


# ---- every key of every ownership check still refuses a row of another owner --------------


@pytest.mark.parametrize("keys", [
    pytest.param(("subscription_id",), id="row_id"),
    pytest.param(("subscription_ref",), id="subscription_ref"),
    pytest.param(("provider_subscription_id_hmac", "provider_subscription_id_fingerprint",
                  "provider_subscription_id_ciphertext", "provider_ref_key_id"), id="stripe_subscription_id"),
])
def test_a_subscription_write_is_refused_when_one_of_its_keys_is_another_users_subscription(two_subscribers, real_db_conn, keys):
    (scope_a, customer_a, _), (_, _, stored_b) = two_subscribers
    # User A's own subscription is over, so only the borrowed key can cause the refusal.
    own = _customer(scope_a, customer_id=customer_a["customer_id"], customer_ref=customer_a["customer_ref"],
                    provider_customer_id_hmac=customer_a["provider_customer_id_hmac"],
                    provider_customer_id_fingerprint=customer_a["provider_customer_id_fingerprint"])
    with real_db_conn.cursor() as cur:
        cur.execute("UPDATE billing_subscriptions SET status = 'canceled', plan_code = 'free', tier_code = NULL, tier_name = NULL "
                    "WHERE billing_group_id = %s", (scope_a["group"],))
    real_db_conn.commit()

    with pytest.raises(ConflictError):
        _subscription(scope_a, own, observed_at=_seconds(100), **{**_stripe_ref(), **{key: stored_b[key] for key in keys}})

    assert _subscription_row(real_db_conn, stored_b["subscription_id"]) == {"status": "active", "last_synced_at": _naive(_seconds(1))}
    assert _count(real_db_conn, "billing_entitlement_history", "billing_group_id", scope_a["group"]) == 1


def test_a_second_live_subscription_for_the_same_user_and_group_is_refused(two_subscribers, real_db_conn):
    (scope, customer, stored), _ = two_subscribers

    with pytest.raises(ConflictError):
        _subscription(scope, customer, observed_at=_seconds(100), **_stripe_ref())

    assert _count(real_db_conn, "billing_entitlement_history", "billing_group_id", scope["group"]) == 1
    assert _subscription_row(real_db_conn, stored["subscription_id"])["status"] == "active"


def test_a_subscription_ref_that_another_users_checkout_reserved_is_refused(scopes, real_db_conn):  # noqa: F811
    scope_a, scope_b = scopes
    reserved = _id("bsub")
    _checkout(scope_b, None, subscription_ref=reserved, intent_type="subscription", plan_code="plus",
              tier_code="plus", tier_name="Plus", credit_product_code=None)

    with pytest.raises(ConflictError):
        _subscription(scope_a, _customer(scope_a), observed_at=_seconds(100), subscription_ref=reserved, **_stripe_ref())

    assert _count(real_db_conn, "billing_entitlement_history", "billing_group_id", scope_a["group"]) == 0


@pytest.mark.parametrize("keys", [
    pytest.param(("purchase_id",), id="row_id"),
    pytest.param(("provider_payment_intent_id_hmac", "provider_payment_intent_id_fingerprint",
                  "provider_payment_intent_id_ciphertext", "provider_ref_key_id"), id="stripe_payment_intent_id"),
    pytest.param(("provider_charge_id_hmac", "provider_charge_id_fingerprint",
                  "provider_charge_id_ciphertext", "provider_ref_key_id"), id="stripe_charge_id"),
])
@pytest.mark.parametrize("owner", ["another_user", "same_user_other_purchase"])
def test_a_purchase_write_is_refused_when_one_of_its_keys_is_another_purchase(two_buyers, real_db_conn, keys, owner):
    (scope_a, _), (scope_b, stored_b) = two_buyers
    writer = scope_a if owner == "another_user" else scope_b

    with pytest.raises(ConflictError):
        _purchase(writer, quantity=9, **{**_payment_ref(), **{key: stored_b[key] for key in keys}})

    assert _purchase_row(real_db_conn, stored_b["purchase_id"]) == {"status": "paid", "quantity": 1}
    assert _count(real_db_conn, "billing_purchase_history", "purchase_id", stored_b["purchase_id"]) == 1


def test_a_purchase_is_refused_when_its_checkout_belongs_to_another_purchase_or_user(scopes, real_db_conn):  # noqa: F811
    scope_a, scope_b = scopes
    own_checkout = _checkout(scope_a, _id("bpur"))
    foreign_checkout = _checkout(scope_b, _id("bpur"))

    with pytest.raises(ConflictError):  # found by checkout ref: it was opened for another purchase
        _purchase(scope_a, purchase_ref=_id("bpur"), checkout_ref=own_checkout["checkout_ref"])
    with pytest.raises(ConflictError):  # found by purchase ref: another user's checkout reserved it
        _purchase(scope_a, purchase_ref=foreign_checkout["purchase_ref"])

    assert _count(real_db_conn, "billing_purchase_history", "billing_group_id", scope_a["group"]) == 0
    assert _purchase(scope_a, purchase_ref=own_checkout["purchase_ref"], checkout_ref=own_checkout["checkout_ref"])["purchase_status"] == "paid"


def test_a_second_live_customer_for_the_same_user_and_group_is_refused(scopes, real_db_conn):  # noqa: F811
    scope, _ = scopes
    stored = _customer(scope)

    with pytest.raises(ConflictError):
        _customer(scope)  # new row id, ref and Stripe customer id for a user who already has a live customer

    assert _count(real_db_conn, "billing_customers", "billing_group_id", scope["group"]) == 1
    assert _customer(scope, **{key: stored[key] for key in _SAME_CUSTOMER})["customer_id"] == stored["customer_id"]


@pytest.mark.parametrize("found_by", ["payment_intent_id_hmac", "charge_id_hmac", "purchase_ref"])
def test_an_event_lookup_is_refused_when_its_references_name_different_purchases(two_buyers, found_by):
    (scope_a, stored_a), (_, stored_b) = two_buyers
    reference = {
        "payment_intent_id_hmac": stored_a["provider_payment_intent_id_hmac"],
        "charge_id_hmac": stored_a["provider_charge_id_hmac"],
        "purchase_ref": stored_a["purchase_ref"],
    }
    contradiction = (
        {"payment_intent_id_hmac": stored_b["provider_payment_intent_id_hmac"]}
        if found_by == "purchase_ref"
        else {"purchase_ref": _id("bpur")}
    )

    with pytest.raises(ConflictError):
        _lookup(scope_a, **{found_by: reference[found_by]}, **contradiction)

    assert _lookup(scope_a, **{found_by: reference[found_by]})["purchase_id"] == stored_a["purchase_id"]
