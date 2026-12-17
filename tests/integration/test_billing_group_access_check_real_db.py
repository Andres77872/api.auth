"""The check that a user can reach a billing group, on disposable MySQL.

Three billing writes ask whether the user can reach the project's billing group: storing a
Checkout intent, storing a new customer, and writing a purchase that has no Checkout intent
of its own. They read the view `v_user_billing_group_access`.

Read inside `IF EXISTS`, or filtered by `NEW.column` in a trigger, MySQL built that view for
every user and kept a shared lock on every row of `users` and of the group and project
tables until the write ended. So each Checkout waited for any account being changed, and
every account change waited for each Checkout. The view is now read with `SELECT ... INTO`
and filtered by local variables: MySQL reaches the user's rows by index and locks none.

These tests show three things that doubles cannot:

- the answer is the same as before, for each way a user can have or lack access;
- a write does not wait for rows of another user that another session has locked;
- the check reads no more rows when the database holds more users.

The read no longer locks the rows it examines, so it sees what was committed when the write
began. A grant or a removal committed before a Checkout starts is seen by that Checkout.
"""
from __future__ import annotations

import secrets

import pytest

from src.Util.error_handler import ConflictError
from tests.integration.conftest import _get_real_connection
from tests.integration.test_billing_concurrent_writes_real_db import _finishes_while, _payment_ref
from tests.integration.test_billing_scope_real_db import (  # noqa: F401  (scopes is a fixture)
    _checkout,
    _customer,
    _id,
    _purchase,
    scopes,
)

pytestmark = pytest.mark.real_db

EXTRA_USERS = 30  # users added between two measurements; the old check read about 17 rows more for each

# One way to lose access per row the view joins. Each statement takes the user's id and the project's.
_WAYS_TO_LOSE_ACCESS = {
    "the_account_is_switched_off": "UPDATE users SET is_active = 0 WHERE id = %(user)s",
    "the_user_leaves_the_user_group": "UPDATE user_group_members SET is_active = 0 WHERE user_id = %(user)s",
    "the_user_group_is_switched_off": (
        "UPDATE user_groups ug JOIN user_group_members ugm ON ugm.user_group_id = ug.id "
        "SET ug.is_active = 0 WHERE ugm.user_id = %(user)s"
    ),
    "the_user_group_loses_the_project_group": (
        "UPDATE user_group_project_groups ugpg JOIN user_group_members ugm ON ugm.user_group_id = ugpg.user_group_id "
        "SET ugpg.is_active = 0 WHERE ugm.user_id = %(user)s"
    ),
    "the_project_group_is_switched_off": (
        "UPDATE project_groups pg JOIN project_group_members pgm ON pgm.project_group_id = pg.id "
        "SET pg.is_active = 0 WHERE pgm.project_id = %(project)s"
    ),
    "the_project_leaves_the_project_group": "UPDATE project_group_members SET is_active = 0 WHERE project_id = %(project)s",
    "the_project_is_switched_off": "UPDATE projects SET is_active = 0 WHERE id = %(project)s",
    "the_project_is_archived": "UPDATE projects SET archived = TRUE WHERE id = %(project)s",
    "the_project_leaves_the_billing_group": "UPDATE billing_group_projects SET status = 'removed' WHERE project_id = %(project)s",
}

_ROWS_READ = (
    "SELECT CAST(SUM(VARIABLE_VALUE) AS UNSIGNED) AS n FROM performance_schema.session_status "
    "WHERE VARIABLE_NAME LIKE 'Handler_read%%'"
)


def _change(conn, sql: str, scope) -> None:
    with conn.cursor() as cur:
        changed = cur.execute(sql, {"user": scope["user"]["id"], "project": scope["project"]["id"]})
    conn.commit()
    assert changed >= 1, "the change touched no row"


def _as_user(scope, user) -> dict:
    """The same project and billing group, asked for by another user."""

    return {**scope, "user": user}


def _checkout_intent_insert(scope):
    digest = secrets.token_bytes(32)
    return (
        """INSERT INTO billing_checkout_intents
           (id, user_id, project_id, billing_group_id, provider, checkout_ref, purchase_ref, intent_type,
            provider_price_ref_type, provider_price_ref_hmac, provider_price_ref_fingerprint,
            idempotency_key_hmac, canonical_request_hash, credit_product_code, quantity, safe_metadata)
           VALUES (%s, %s, %s, %s, 'stripe', %s, %s, 'credit_purchase', 'price_id', %s, %s, %s, %s,
                   'credits_small', 1, '{}')""",
        (_id("bci"), scope["user"]["id"], scope["project"]["id"], scope["group"], _id("bco"), _id("bpur"),
         digest, digest.hex()[:12], secrets.token_bytes(32), secrets.token_bytes(32)),
    )


def _new_customer_insert(scope):
    digest = secrets.token_bytes(32)
    return (
        """INSERT INTO billing_customers
           (id, user_id, billing_group_id, provider, customer_ref, provider_customer_id_ciphertext,
            provider_customer_id_hmac, provider_customer_id_fingerprint, provider_ref_key_id,
            provider_ref_encryption_alg, status, created_at, updated_at, safe_metadata)
           VALUES (%s, %s, %s, 'stripe', %s, %s, %s, %s, 'test-key', 'fernet-v1', 'active', NOW(), NOW(), '{}')""",
        (_id("bcustrow"), scope["user"]["id"], scope["group"], _id("bcust"), b"encrypted-test-ref",
         digest, digest.hex()[:12]),
    )


def _purchase_without_checkout_check(scope):
    return (
        "CALL sp_billing_assert_purchase_scope(%s, %s, %s, 'stripe', NULL, %s, NULL)",
        (scope["user"]["id"], scope["project"]["id"], scope["group"], _id("bpur")),
    )


_STATEMENTS = {
    "checkout_intent": _checkout_intent_insert,
    "new_customer": _new_customer_insert,
    "purchase_without_checkout": _purchase_without_checkout_check,
}


def _rows_read(statement) -> int:
    """Rows MySQL read to run one statement, in a session of its own that changes nothing."""

    sql, args = statement
    conn = _get_real_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(_ROWS_READ)
            before = int(cur.fetchone()["n"])
            cur.execute(sql, args)
            cur.execute(_ROWS_READ)
            return int(cur.fetchone()["n"]) - before
    finally:
        conn.rollback()
        conn.close()


def _other_users_rows(scope) -> list[tuple[str, str]]:
    """The account and the project of another user, as rows a change in progress holds locked."""

    return [("users", scope["user"]["id"]), ("projects", scope["project"]["id"])]


# ---- who is let through ----------------------------------------------------------------


def test_a_user_who_can_reach_the_project_is_let_through_by_the_three_checks(scopes):  # noqa: F811
    scope, _ = scopes

    intent = _checkout(scope, _id("bpur"))
    customer = _customer(scope)
    purchase = _purchase(scope, **_payment_ref())  # a purchase with no Checkout intent of its own

    assert intent["checkout_ref"]
    assert customer["customer_id"]
    assert (int(purchase["applied"]), purchase["purchase_status"]) == (1, "paid")


def test_a_user_of_another_project_is_refused_by_the_three_checks(scopes, real_db_conn):  # noqa: F811
    scope, other = scopes
    outsider = _as_user(scope, other["user"])

    with pytest.raises(ConflictError):
        _checkout(outsider, _id("bpur"))
    with pytest.raises(ConflictError):
        _customer(outsider)
    with pytest.raises(ConflictError):
        _purchase(outsider, **_payment_ref())

    real_db_conn.rollback()
    with real_db_conn.cursor() as cur:
        for table in ("billing_checkout_intents", "billing_customers", "billing_purchase_events"):
            cur.execute(f"SELECT COUNT(*) AS n FROM {table} WHERE billing_group_id = %s", (scope["group"],))
            assert cur.fetchone()["n"] == 0, table


def test_a_root_user_is_let_through_for_any_project(scopes, real_factory):  # noqa: F811
    scope, _ = scopes
    root = _as_user(scope, real_factory.create_user(user_type="root"))

    assert _checkout(root, _id("bpur"))["checkout_ref"]
    assert _customer(root)["customer_id"]
    assert _purchase(root, **_payment_ref())["purchase_status"] == "paid"


@pytest.mark.parametrize("way", sorted(_WAYS_TO_LOSE_ACCESS))
def test_a_checkout_is_refused_once_the_user_can_no_longer_reach_the_project(scopes, real_db_conn, way):  # noqa: F811
    scope, _ = scopes
    assert _checkout(scope, _id("bpur"))["checkout_ref"]  # let through while the user has access

    _change(real_db_conn, _WAYS_TO_LOSE_ACCESS[way], scope)

    with pytest.raises(ConflictError):
        _checkout(scope, _id("bpur"))


def test_access_given_to_a_user_counts_from_their_next_checkout(scopes, real_factory, real_db_conn):  # noqa: F811
    scope, _ = scopes
    newcomer = _as_user(scope, real_factory.create_user())
    with pytest.raises(ConflictError):
        _checkout(newcomer, _id("bpur"))

    with real_db_conn.cursor() as cur:
        cur.execute("SELECT user_group_id FROM user_group_members WHERE user_id = %s", (scope["user"]["id"],))
        user_group_id = cur.fetchone()["user_group_id"]
    real_db_conn.commit()
    real_factory.link_user_to_group(newcomer["user"]["id"], user_group_id)

    assert _checkout(newcomer, _id("bpur"))["checkout_ref"]


def test_a_user_who_lost_access_keeps_what_their_own_checkout_started(scopes, real_db_conn):  # noqa: F811
    scope, _ = scopes
    intent = _checkout(scope, _id("bpur"))
    _change(real_db_conn, _WAYS_TO_LOSE_ACCESS["the_user_leaves_the_user_group"], scope)

    customer = _customer(scope)  # allowed by the Checkout intent the user already has in the group
    purchase = _purchase(scope, purchase_ref=intent["purchase_ref"], checkout_ref=intent["checkout_ref"])

    assert customer["customer_id"]
    assert purchase["purchase_status"] == "paid"
    with pytest.raises(ConflictError):
        _purchase(scope, **_payment_ref())  # a purchase with no Checkout of its own still needs access


# ---- what the check locks and reads ----------------------------------------------------


def test_starting_a_checkout_does_not_wait_for_another_users_account_being_changed(scopes):  # noqa: F811
    scope, other = scopes

    intent = _finishes_while(_other_users_rows(other), lambda: _checkout(scope, _id("bpur")))

    assert intent["checkout_ref"]


def test_storing_a_new_customer_does_not_wait_for_another_users_account_being_changed(scopes):  # noqa: F811
    scope, other = scopes

    customer = _finishes_while(_other_users_rows(other), lambda: _customer(scope))

    assert customer["customer_id"]


def test_a_purchase_without_a_checkout_does_not_wait_for_another_users_account_being_changed(scopes):  # noqa: F811
    scope, other = scopes

    purchase = _finishes_while(_other_users_rows(other), lambda: _purchase(scope, **_payment_ref()))

    assert (int(purchase["applied"]), purchase["purchase_status"]) == (1, "paid")


@pytest.mark.parametrize("operation", sorted(_STATEMENTS))
def test_the_access_check_reads_no_more_rows_when_there_are_more_users(scopes, real_factory, operation):  # noqa: F811
    scope, _ = scopes
    before = _rows_read(_STATEMENTS[operation](scope))

    for _ in range(EXTRA_USERS):
        real_factory.create_full_chain()
    after = _rows_read(_STATEMENTS[operation](scope))

    assert after - before < EXTRA_USERS, f"read {after - before} more rows after adding {EXTRA_USERS} users"
