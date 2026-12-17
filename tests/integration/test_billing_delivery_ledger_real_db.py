"""The webhook delivery ledger and the purchase transition rule, on disposable MySQL.

`sp_billing_webhook_delivery_record` decides whether a delivery is processed,
`sp_billing_webhook_delivery_mark` records how it ended, and
`sp_billing_purchase_event_record` refuses to move a purchase backwards. Route doubles
cannot prove any of that: the rules live in SQL.
"""
from __future__ import annotations

import json
import secrets
import time
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

from src.Util import auth_constants as constants
from src.Util.db import db_billing
from src.Util.error_handler import ConflictError, DatabaseError, ErrorCode
from tests.integration.test_billing_real_db import _real_db, _tuple_connection
from tests.integration.test_billing_scope_real_db import _id, _purchase, _read, scopes  # noqa: F401  (scopes is a fixture)

pytestmark = pytest.mark.real_db

LEASE_SECONDS = constants.BILLING_WEBHOOK_DELIVERY_LEASE_SECONDS


def _record(group_id, event_hmac, **overrides):
    args = dict(delivery_id=_id("bwhd"), provider="stripe", billing_group_id=group_id,
                provider_event_id_hmac=event_hmac, provider_event_id_fingerprint=event_hmac.hex()[:12],
                event_type="customer.subscription.updated", raw_body_sha256=secrets.token_bytes(32),
                signature_valid=True, status="received",
                sanitized_metadata={"route": "/webhooks/stripe", "reason": "verified"})
    args.update(overrides)
    with _real_db():
        return db_billing.record_webhook_delivery(**args)


def _mark(delivery_id, status, reason=None):
    with _real_db():
        return db_billing.mark_webhook_delivery(delivery_id=delivery_id, status=status, reason=reason)


def _row(conn, delivery_id):
    conn.rollback()  # leave any open snapshot so the row another connection committed is visible
    with conn.cursor() as cur:
        cur.execute(
            """SELECT status, processed_at, retry_after_at, sanitized_metadata,
                      TIMESTAMPDIFF(SECOND, NOW(), retry_after_at) AS lease_seconds_left
               FROM billing_webhook_deliveries WHERE id = %s""",
            (delivery_id,),
        )
        row = cur.fetchone()
    row["sanitized_metadata"] = json.loads(row["sanitized_metadata"]) if row["sanitized_metadata"] else None
    return row


def _update(conn, delivery_id, assignments):
    with conn.cursor() as cur:
        cur.execute(f"UPDATE billing_webhook_deliveries SET {assignments} WHERE id = %s", (delivery_id,))
    conn.commit()


@pytest.fixture
def group(scopes):  # noqa: F811
    return scopes[0]["group"]


def test_new_delivery_is_accepted_and_holds_a_lease(group, real_db_conn):
    result = _record(group, secrets.token_bytes(32))

    assert (result["delivery_status"], result["in_progress"], result["previous_status"]) == ("accepted", 0, None)
    row = _row(real_db_conn, result["delivery_id"])
    assert row["status"] == "received" and row["processed_at"] is None
    assert LEASE_SECONDS - 5 <= row["lease_seconds_left"] <= LEASE_SECONDS, "the SQL lease and the Python constant must agree"


def test_second_delivery_while_the_first_is_in_flight_is_not_accepted(group, real_db_conn):
    event = secrets.token_bytes(32)
    first = _record(group, event)

    second = _record(group, event)

    assert second["delivery_id"] == first["delivery_id"]
    assert (second["delivery_status"], second["in_progress"], second["previous_status"]) == ("replay", 1, "received")
    assert _row(real_db_conn, first["delivery_id"])["status"] == "received"


def test_processed_delivery_is_final_and_its_duplicate_is_counted_as_a_replay(group, real_db_conn):
    event = secrets.token_bytes(32)
    first = _record(group, event)
    marked = _mark(first["delivery_id"], "processed", "facts_written")

    row = _row(real_db_conn, first["delivery_id"])
    assert marked["rows_updated"] == 1
    assert row["status"] == "processed" and row["processed_at"] is not None and row["retry_after_at"] is None
    assert row["sanitized_metadata"] == {"route": "/webhooks/stripe", "reason": "verified", "outcome": "facts_written"}

    for expected_previous in ("processed", "replay"):
        duplicate = _record(group, event)
        assert (duplicate["delivery_status"], duplicate["in_progress"], duplicate["previous_status"]) == (
            "replay", 0, expected_previous)
    assert _row(real_db_conn, first["delivery_id"])["status"] == "replay"


@pytest.mark.parametrize("outcome", ["failed", "resync_required", "ignored"])
def test_delivery_that_did_not_end_processed_is_accepted_again(group, real_db_conn, outcome):
    event = secrets.token_bytes(32)
    first = _record(group, event)
    _mark(first["delivery_id"], outcome, "fact_write_failed")

    retry = _record(group, event)

    assert retry["delivery_id"] == first["delivery_id"], "the retry reuses the row; the event is recorded once"
    assert (retry["delivery_status"], retry["in_progress"], retry["previous_status"]) == ("accepted", 0, outcome)
    row = _row(real_db_conn, first["delivery_id"])
    assert row["status"] == "processing" and row["processed_at"] is None
    assert LEASE_SECONDS - 5 <= row["lease_seconds_left"] <= LEASE_SECONDS

    # The retry in flight holds the lease like a first delivery does.
    assert _record(group, event)["in_progress"] == 1
    _mark(first["delivery_id"], "processed", "facts_written")
    assert _row(real_db_conn, first["delivery_id"])["status"] == "processed"


@pytest.mark.parametrize("status", ["received", "processing"])
def test_delivery_abandoned_past_its_lease_is_accepted_again(group, real_db_conn, status):
    event = secrets.token_bytes(32)
    first = _record(group, event)
    _update(real_db_conn, first["delivery_id"],
            f"status = '{status}', retry_after_at = DATE_SUB(NOW(), INTERVAL 1 SECOND)")

    retry = _record(group, event)

    assert (retry["delivery_status"], retry["in_progress"], retry["previous_status"]) == ("accepted", 0, status)
    assert _row(real_db_conn, first["delivery_id"])["status"] == "processing"


def test_row_recorded_before_leases_existed_counts_its_lease_from_received_at(group, real_db_conn):
    """Every delivery recorded before outcomes were tracked is `received` with no lease."""

    recent, old = secrets.token_bytes(32), secrets.token_bytes(32)
    recent_row, old_row = _record(group, recent), _record(group, old)
    _update(real_db_conn, recent_row["delivery_id"], "retry_after_at = NULL")
    _update(real_db_conn, old_row["delivery_id"],
            f"""retry_after_at = NULL,
                received_at = DATE_SUB(NOW(), INTERVAL {LEASE_SECONDS + 60} SECOND),
                expires_at = DATE_ADD(DATE_SUB(NOW(), INTERVAL {LEASE_SECONDS + 60} SECOND), INTERVAL 90 DAY)""")

    assert _record(group, recent)["in_progress"] == 1
    resent = _record(group, old)
    assert (resent["delivery_status"], resent["previous_status"]) == ("accepted", "received")


def test_late_failure_report_cannot_undo_a_processed_delivery(group, real_db_conn):
    """A delivery that lost its lease finishes after the one that took over."""

    first = _record(group, secrets.token_bytes(32))
    _mark(first["delivery_id"], "processed", "facts_written")

    late = _mark(first["delivery_id"], "failed", "fact_write_failed")

    assert late["rows_updated"] == 0
    row = _row(real_db_conn, first["delivery_id"])
    assert row["status"] == "processed" and row["sanitized_metadata"]["outcome"] == "facts_written"


def test_success_report_replaces_an_earlier_failure(group, real_db_conn):
    first = _record(group, secrets.token_bytes(32))
    _mark(first["delivery_id"], "failed", "fact_write_failed")

    assert _mark(first["delivery_id"], "processed", "facts_written")["rows_updated"] == 1
    assert _row(real_db_conn, first["delivery_id"])["status"] == "processed"


def test_mark_refuses_a_status_that_is_not_an_outcome(group):
    first = _record(group, secrets.token_bytes(32))
    for status in ("received", "processing", "replay", "rejected", "", None):
        with pytest.raises(ConflictError):
            _mark(first["delivery_id"], status)


def test_same_event_id_in_another_billing_group_is_a_separate_delivery(scopes):  # noqa: F811
    event = secrets.token_bytes(32)
    first = _record(scopes[0]["group"], event)
    _mark(first["delivery_id"], "processed", "facts_written")

    other = _record(scopes[1]["group"], event)

    assert other["delivery_status"] == "accepted" and other["delivery_id"] != first["delivery_id"]


# --------------------------------------------------------------------------- purchases

def _history(conn, purchase_ref):
    conn.rollback()
    with conn.cursor() as cur:
        cur.execute(
            """SELECT previous_status, new_status, reason, sanitized_metadata
               FROM billing_purchase_history WHERE purchase_ref = %s ORDER BY created_at, id""",
            (purchase_ref,),
        )
        rows = cur.fetchall()
    for row in rows:
        row["sanitized_metadata"] = json.loads(row["sanitized_metadata"]) if row["sanitized_metadata"] else None
    return rows


def _purchase_row(conn, purchase_ref):
    conn.rollback()
    with conn.cursor() as cur:
        cur.execute(
            """SELECT status, paid_at, refunded_at, disputed_at, provider_charge_id_hmac
               FROM billing_purchase_events WHERE purchase_ref = %s""",
            (purchase_ref,),
        )
        return cur.fetchone()


def test_late_paid_event_does_not_replace_a_refund(scopes, real_db_conn):  # noqa: F811
    a, _ = scopes
    refunded = _purchase(a, status="refunded", paid_at=None, refunded_at=None, reason="charge_refunded")
    ref = refunded["purchase_ref"]
    assert (refunded["purchase_status"], refunded["applied"]) == ("refunded", 1)

    late = _purchase(a, purchase_ref=ref, purchase_id=refunded["purchase_id"], status="paid",
                     reason="checkout_payment_completed", safe_metadata={"event_type": "checkout.session.completed"})

    assert (late["purchase_status"], late["applied"]) == ("refunded", 0)
    row = _purchase_row(real_db_conn, ref)
    assert row["status"] == "refunded"
    assert row["paid_at"] is None, "a discarded observation must not stamp its own time on the purchase"
    assert _read(a, ref)["status"] == "refunded"
    applied, discarded = _history(real_db_conn, ref)
    assert (applied["previous_status"], applied["new_status"], applied["reason"]) == (None, "refunded", "charge_refunded")
    assert (discarded["previous_status"], discarded["new_status"], discarded["reason"]) == (
        "refunded", "refunded", "stale_observation_discarded")
    assert discarded["sanitized_metadata"] == {
        "event_type": "checkout.session.completed",
        "discarded_status": "paid",
        "discarded_reason": "checkout_payment_completed",
    }


def test_repeated_dispute_opening_does_not_replace_the_dispute_outcome(scopes, real_db_conn):  # noqa: F811
    a, _ = scopes
    purchase = _purchase(a, status="paid")
    ref, same = purchase["purchase_ref"], {"purchase_ref": purchase["purchase_ref"], "purchase_id": purchase["purchase_id"]}
    _purchase(a, **same, status="disputed", reason="dispute_created")
    assert _purchase(a, **same, status="dispute_lost", reason="dispute_closed")["applied"] == 1

    repeated = _purchase(a, **same, status="disputed", reason="dispute_created", safe_metadata=None)

    assert (repeated["purchase_status"], repeated["applied"]) == ("dispute_lost", 0)
    assert _purchase_row(real_db_conn, ref)["status"] == "dispute_lost"
    assert _history(real_db_conn, ref)[-1]["sanitized_metadata"] == {
        "discarded_status": "disputed", "discarded_reason": "dispute_created"}


@pytest.mark.parametrize(("stored", "observed", "applied"), [
    # forward moves
    ("unknown", "pending", True), ("pending", "paid", True), ("paid", "partially_refunded", True),
    ("partially_refunded", "refunded", True), ("paid", "refunded", True), ("paid", "disputed", True),
    ("disputed", "dispute_won", True), ("disputed", "dispute_lost", True), ("dispute_won", "refunded", True),
    ("refunded", "disputed", True), ("paid", "paid", True), ("unknown", "unknown", True),
    # an observation that would move the purchase backwards
    ("paid", "unknown", False), ("refunded", "unknown", False), ("paid", "pending", False),
    ("refunded", "pending", False), ("dispute_lost", "pending", False), ("partially_refunded", "paid", False),
    ("refunded", "paid", False), ("disputed", "paid", False), ("dispute_won", "paid", False),
    ("dispute_lost", "paid", False), ("refunded", "partially_refunded", False),
    ("dispute_won", "disputed", False), ("dispute_lost", "disputed", False),
])
def test_purchase_transition_rule(scopes, real_db_conn, stored, observed, applied):  # noqa: F811
    a, _ = scopes
    purchase = _purchase(a, status=stored)

    result = _purchase(a, purchase_ref=purchase["purchase_ref"], purchase_id=purchase["purchase_id"], status=observed)

    expected = observed if applied else stored
    assert (result["purchase_status"], bool(result["applied"])) == (expected, applied)
    assert _purchase_row(real_db_conn, purchase["purchase_ref"])["status"] == expected


def test_discarded_observation_still_fills_missing_provider_references(scopes, real_db_conn):  # noqa: F811
    """A late event can carry the charge id a later dispute is resolved by."""

    a, _ = scopes
    refunded = _purchase(a, status="refunded")
    charge = secrets.token_bytes(32)

    late = _purchase(a, purchase_ref=refunded["purchase_ref"], purchase_id=refunded["purchase_id"], status="paid",
                     provider_charge_id_hmac=charge, provider_charge_id_ciphertext=b"encrypted-charge-ref",
                     provider_charge_id_fingerprint=charge.hex()[:12], provider_ref_key_id="test-key")

    assert late["applied"] == 0
    row = _purchase_row(real_db_conn, refunded["purchase_ref"])
    assert row["status"] == "refunded" and bytes(row["provider_charge_id_hmac"]) == charge


# --------------------------------------------------------------------------- metrics

def test_webhook_metrics_count_delivery_outcomes(group, real_db_conn, monkeypatch):
    from src.Util import system_metrics

    monkeypatch.setattr(system_metrics, "get_connection", _tuple_connection)
    monkeypatch.setattr(system_metrics, "load_stripe_config", lambda: SimpleNamespace(webhooks_enabled=True))
    monkeypatch.setattr(system_metrics.SystemMetrics, "_redis_count_for_prefix", staticmethod(lambda _prefix: {}))
    counters = ("retrying_deliveries", "failed_deliveries_24h", "abandoned_deliveries_24h", "duplicate_events_24h")
    before = system_metrics.SystemMetrics.get_billing_webhook_metrics()
    assert before["status"] == "healthy", before

    def delivery(outcome=None):
        event = secrets.token_bytes(32)
        row = _record(group, event)
        if outcome:
            _mark(row["delivery_id"], outcome, "test")
        return event, row["delivery_id"]

    delivery("failed")
    delivery("resync_required")
    delivery("ignored")
    delivery("processed")
    replayed_event, _ = delivery("processed")
    _record(group, replayed_event)
    delivery()  # in flight, inside its lease
    _, abandoned = delivery()
    _update(real_db_conn, abandoned, "retry_after_at = DATE_SUB(NOW(), INTERVAL 1 SECOND)")
    failed_event, _ = delivery("failed")
    _record(group, failed_event)  # a retry in flight: `processing`
    _, slow = delivery("processed")
    _update(real_db_conn, slow, "processed_at = DATE_ADD(received_at, INTERVAL 7200 SECOND)")

    after = system_metrics.SystemMetrics.get_billing_webhook_metrics()

    deltas = {name: after[name] - before[name] for name in counters}
    assert deltas == {
        "retrying_deliveries": 3,  # failed + resync_required + the retry in flight
        "failed_deliveries_24h": 1,
        "abandoned_deliveries_24h": 1,
        "duplicate_events_24h": 1,
    }
    assert after["max_delivery_lag_seconds"] >= 7200


# --------------------------------------------------------------------------- the route on MySQL

WEBHOOK_SECRET = "whsec_delivery_ledger_real_db"


@pytest.fixture
def webhook(scopes, monkeypatch, real_db_conn):  # noqa: F811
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
    app = FastAPI()
    app.include_router(stripe_webhooks.router)
    purchase_ref = _id("bpur")
    payload = {
        "id": _id("evt"), "object": "event", "type": "checkout.session.completed",
        "api_version": SUPPORTED_STRIPE_API_VERSION,
        "data": {"object": {
            "id": _id("cs"), "object": "checkout.session", "mode": "payment", "status": "complete",
            "payment_status": "paid", "payment_intent": _id("pi"),
            "metadata": {"user_hash": scope["user"]["user_hash"], "project_hash": scope["project"]["project_hash"],
                         "api_auth_purchase_ref": purchase_ref, "consumer_credit_product_code": "credits_small"},
        }},
    }
    raw = json.dumps(payload).encode()

    async def post():
        timestamp = int(time.time())
        signature = compute_stripe_webhook_signature(raw_body=raw, timestamp=timestamp, webhook_secret=WEBHOOK_SECRET)
        with _real_db():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as http:
                return await http.post("/webhooks/stripe/ledger-group", content=raw,
                                       headers={"Stripe-Signature": f"t={timestamp},v1={signature}"})

    def ledger_row():
        real_db_conn.rollback()
        with real_db_conn.cursor() as cur:
            cur.execute(
                """SELECT id, status, JSON_UNQUOTE(JSON_EXTRACT(sanitized_metadata, '$.outcome')) AS outcome
                   FROM billing_webhook_deliveries WHERE billing_group_id = %s""",
                (scope["group"],),
            )
            [row] = cur.fetchall()
        return row

    return SimpleNamespace(post=post, ledger_row=ledger_row, module=stripe_webhooks, scope=scope, purchase_ref=purchase_ref)


@pytest.mark.asyncio
async def test_failed_purchase_event_is_repaired_by_the_retry_and_then_deduplicated(webhook, monkeypatch):
    real_write = webhook.module.record_purchase_event

    def _database_down(**_kwargs):
        raise DatabaseError(message="Database connection error", error_code=ErrorCode.CONNECTION_ERROR)

    monkeypatch.setattr(webhook.module, "record_purchase_event", _database_down)
    failed = await webhook.post()
    assert failed.status_code == 500
    assert (webhook.ledger_row()["status"], webhook.ledger_row()["outcome"]) == ("failed", "fact_write_failed")
    assert _read(webhook.scope, webhook.purchase_ref) is None

    monkeypatch.setattr(webhook.module, "record_purchase_event", real_write)
    retry = await webhook.post()
    assert (retry.status_code, retry.json()) == (200, {"success": True, "status": "accepted"})
    assert (webhook.ledger_row()["status"], webhook.ledger_row()["outcome"]) == ("processed", "facts_written")
    assert _read(webhook.scope, webhook.purchase_ref)["status"] == "paid"

    duplicate = await webhook.post()
    assert duplicate.json() == {"success": True, "status": "duplicate_replay_accepted"}
    assert webhook.ledger_row()["status"] == "replay"


@pytest.mark.asyncio
async def test_event_whose_process_died_is_processed_once_its_lease_runs_out(webhook, monkeypatch, real_db_conn):
    real_write = webhook.module.record_purchase_event

    def _process_dies(**_kwargs):
        raise KeyboardInterrupt  # nothing downstream gets to report an outcome

    monkeypatch.setattr(webhook.module, "record_purchase_event", _process_dies)
    with pytest.raises(KeyboardInterrupt):
        await webhook.post()
    assert webhook.ledger_row()["status"] == "received"

    monkeypatch.setattr(webhook.module, "record_purchase_event", real_write)
    assert (await webhook.post()).status_code == 503, "the first delivery may still be running"
    assert _read(webhook.scope, webhook.purchase_ref) is None

    _update(real_db_conn, webhook.ledger_row()["id"], "retry_after_at = DATE_SUB(NOW(), INTERVAL 1 SECOND)")
    retry = await webhook.post()
    assert (retry.status_code, retry.json()) == (200, {"success": True, "status": "accepted"})
    assert webhook.ledger_row()["status"] == "processed"
    assert _read(webhook.scope, webhook.purchase_ref)["status"] == "paid"
