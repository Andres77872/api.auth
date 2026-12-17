"""The Stripe webhook records how each delivery ended, and a delivery that did not end well is processed again.

Before this, the ledger answered `replay` for any event it had seen, so an event whose
facts were never written could not be repaired by Stripe's retry or by a manual resend.

The ledger and every write are doubles here. `FakeDeliveryLedger` follows the contract of
`sp_billing_webhook_delivery_record` and `sp_billing_webhook_delivery_mark`; the procedures
themselves are tested on MySQL in `test_billing_delivery_ledger_real_db.py`.
"""

from __future__ import annotations

import copy
import importlib
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from src.Util.error_handler import ConflictError, DatabaseError, ErrorCode
from src.Util.stripe.security import compute_stripe_webhook_signature
from tests.helpers import stripe_subscriptions


ROOT = Path(__file__).resolve().parents[2]
WEBHOOK_ROOT = ROOT / "tests" / "fixtures" / "stripe" / "webhooks"
WEBHOOK_PATH = "/webhooks/stripe/test-group"
SCOPE = {"user_id": "usr-1", "project_id": "prj-1", "billing_group_id": "bg-1"}
PURCHASE_LOOKUP = {
    "matched_by": "purchase",
    "user_id": "usr-1",
    "project_id": "prj-1",
    "billing_group_id": "bg-1",
    "customer_id": "bcustrow-1",
    "purchase_id": "bpe-1",
    "purchase_ref": "bpur-c91a765a69097e3dedb5b55f6b8daf6c",
    "purchase_status": "paid",
}
SUBSCRIPTION_LOOKUP = {
    "matched_by": "subscription",
    "user_id": "usr-1",
    "billing_group_id": "bg-1",
    "customer_id": "bcustrow-1",
    "subscription_id": "bsubrow-1",
    "subscription_ref": "bsub-b2dbca0a1198e8051126c02b578465c4",
    "subscription_status": "active",
}


class FakeDeliveryLedger:
    """In-memory ledger with the contract of the two delivery procedures."""

    FINAL = {"processed", "replay"}
    IN_FLIGHT = {"received", "processing"}

    def __init__(self) -> None:
        self.rows: dict[tuple[str, bytes], dict[str, Any]] = {}
        self.marks: list[dict[str, Any]] = []

    def record(self, **kwargs: Any) -> dict[str, Any]:
        key = (kwargs["billing_group_id"], kwargs["provider_event_id_hmac"])
        row = self.rows.get(key)
        if row is None:
            self.rows[key] = {"delivery_id": kwargs["delivery_id"], "status": "received", "lease_active": True, "outcome": None}
            return {"delivery_id": kwargs["delivery_id"], "delivery_status": "accepted", "in_progress": 0, "previous_status": None}
        previous = row["status"]
        if previous in self.FINAL:
            row["status"] = "replay"
            return {"delivery_id": row["delivery_id"], "delivery_status": "replay", "in_progress": 0, "previous_status": previous}
        if previous in self.IN_FLIGHT and row["lease_active"]:
            return {"delivery_id": row["delivery_id"], "delivery_status": "replay", "in_progress": 1, "previous_status": previous}
        row.update(status="processing", lease_active=True)
        return {"delivery_id": row["delivery_id"], "delivery_status": "accepted", "in_progress": 0, "previous_status": previous}

    def mark(self, *, delivery_id: str, status: str, reason: str | None = None) -> dict[str, Any]:
        self.marks.append({"delivery_id": delivery_id, "status": status, "reason": reason})
        row = next(item for item in self.rows.values() if item["delivery_id"] == delivery_id)
        if status == "processed" or row["status"] not in self.FINAL:
            row.update(status=status, lease_active=False, outcome=reason)
            return {"delivery_id": delivery_id, "delivery_status": status, "rows_updated": 1}
        return {"delivery_id": delivery_id, "delivery_status": status, "rows_updated": 0}

    def only_row(self) -> dict[str, Any]:
        [row] = self.rows.values()
        return row

    def abandon(self) -> None:
        """The process died: the delivery never reported an outcome and its lease ran out."""

        self.only_row()["lease_active"] = False


def _route_module():
    return importlib.import_module("src.routes.stripe_webhooks")


def _signed(raw: bytes) -> str:
    manifest = json.loads((WEBHOOK_ROOT / "signature_headers.json").read_text(encoding="utf-8"))
    timestamp = int(time.time())
    digest = compute_stripe_webhook_signature(raw_body=raw, timestamp=timestamp, webhook_secret=manifest["fixture_secret"])
    return f"t={timestamp},v1={digest}"


def _fixture(filename: str) -> bytes:
    return (WEBHOOK_ROOT / filename).read_bytes()


def _payload(filename: str) -> dict[str, Any]:
    return copy.deepcopy(json.loads((WEBHOOK_ROOT / filename).read_text(encoding="utf-8")))


def _raw(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")


def _procedure_rejection() -> ConflictError:
    """The error `handle_db_operation` raises when a billing procedure refuses a write with SIGNAL."""

    return ConflictError(
        message="Billing subscription ownership conflict",
        error_code=ErrorCode.STATE_CONFLICT,
        details={"mysql_error_code": 1644, "error_type": "ProcedureSignal"},
    )


def _database_down() -> DatabaseError:
    return DatabaseError(message="Database connection error", error_code=ErrorCode.CONNECTION_ERROR)


@asynccontextmanager
async def _client():
    app = FastAPI(title="Stripe webhook delivery ledger test app")
    app.include_router(_route_module().router)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        yield client


class Harness:
    """The webhook route with a stateful ledger and write doubles whose failures a test can switch.

    `stripe` is what the Stripe API holds for the subscription the route reads. The group's
    `sync_enabled` capability is on, as where a worker runs: a queued job only repairs an
    event when a worker will run it.
    """

    def __init__(self, monkeypatch, *, metadata_scope: dict[str, Any] | None = SCOPE, lookup: dict[str, Any] | None = None):
        module = _route_module()
        manifest = json.loads((WEBHOOK_ROOT / "signature_headers.json").read_text(encoding="utf-8"))
        monkeypatch.setenv("BILLING_ENABLED", "true")
        self.stripe = stripe_subscriptions.install(monkeypatch)
        self.ledger = FakeDeliveryLedger()
        self.observed: list[dict[str, Any]] = []
        self.purchases: list[dict[str, Any]] = []
        self.jobs: list[dict[str, Any]] = []
        self.fail_subscription_write: Exception | None = None
        self.fail_purchase_write: Exception | None = None
        self.fail_enqueue: Exception | None = None
        self.purchase_applied = 1
        self.group_sync_enabled = True

        def _observe(**kwargs):
            if self.fail_subscription_write is not None:
                raise self.fail_subscription_write
            self.observed.append(kwargs)
            return {"subscription_id": kwargs["subscription_id"]}

        def _record_purchase(**kwargs):
            if self.fail_purchase_write is not None:
                raise self.fail_purchase_write
            self.purchases.append(kwargs)
            return {"purchase_id": kwargs["purchase_id"], "purchase_status": kwargs["status"], "applied": self.purchase_applied}

        def _enqueue(**kwargs):
            if self.fail_enqueue is not None:
                raise self.fail_enqueue
            self.jobs.append(kwargs)
            return {"job_id": kwargs["job_id"]}

        monkeypatch.setattr(module, "get_billing_group_by_hash", lambda **_: {"id": "bg-1", "status": "active", "webhooks_enabled": True})
        monkeypatch.setattr(
            module,
            "get_billing_group_operational_credentials",
            lambda **_: {"id": "bg-1", "status": "active", "sync_enabled": self.group_sync_enabled},
        )
        monkeypatch.setattr(module, "get_stripe_account_secrets_for_group", lambda **_: SimpleNamespace(webhook_secret=manifest["fixture_secret"]))
        monkeypatch.setattr(module, "resolve_user_billing_group", lambda **_: dict(metadata_scope) if metadata_scope else None)
        monkeypatch.setattr(module, "resolve_event_scope", lambda **_: dict(lookup) if lookup else None)
        monkeypatch.setattr(module, "record_webhook_delivery", self.ledger.record)
        monkeypatch.setattr(module, "mark_webhook_delivery", self.ledger.mark)
        monkeypatch.setattr(module, "upsert_customer", lambda **kwargs: {"customer_id": "bcustrow-1"})
        monkeypatch.setattr(module, "observe_subscription", _observe)
        monkeypatch.setattr(module, "record_purchase_event", _record_purchase)
        monkeypatch.setattr(module, "enqueue_sync_job", _enqueue)
        monkeypatch.setattr(module, "_invalidate_user_sessions", lambda *_a, **_k: None)

    async def post(self, raw: bytes) -> httpx.Response:
        async with _client() as client:
            return await client.post(
                WEBHOOK_PATH,
                content=raw,
                headers={"Content-Type": "application/json", "User-Agent": "stripe-ledger-test", "Stripe-Signature": _signed(raw)},
            )

    @property
    def delivery(self) -> dict[str, Any]:
        return self.ledger.only_row()


RETRYABLE = {"success": False, "message": "Webhook unavailable."}
ACCEPTED = {"success": True, "status": "accepted"}
DUPLICATE = {"success": True, "status": "duplicate_replay_accepted"}


@pytest.mark.asyncio
async def test_written_facts_mark_the_delivery_processed_and_its_duplicate_writes_nothing(monkeypatch):
    harness = Harness(monkeypatch)
    raw = _fixture("customer_subscription_updated.json")

    first = await harness.post(raw)
    duplicate = await harness.post(raw)

    assert (first.status_code, first.json()) == (200, ACCEPTED)
    assert (duplicate.status_code, duplicate.json()) == (200, DUPLICATE)
    assert len(harness.observed) == 1, "a processed event must not be written again"
    assert harness.ledger.marks == [{"delivery_id": harness.delivery["delivery_id"], "status": "processed", "reason": "facts_written"}]


@pytest.mark.asyncio
async def test_delivery_abandoned_by_a_dead_process_is_processed_when_stripe_retries(monkeypatch):
    """The process died between recording the delivery and writing the fact."""

    harness = Harness(monkeypatch)
    raw = _fixture("customer_subscription_updated.json")
    module = _route_module()
    original = module.observe_subscription

    def _process_dies(**_kwargs):
        raise KeyboardInterrupt  # not an Exception: nothing downstream can report an outcome

    monkeypatch.setattr(module, "observe_subscription", _process_dies)
    with pytest.raises(KeyboardInterrupt):
        await harness.post(raw)
    assert harness.delivery["status"] == "received" and harness.ledger.marks == []

    monkeypatch.setattr(module, "observe_subscription", original)
    while_leased = await harness.post(raw)
    harness.ledger.abandon()
    retry = await harness.post(raw)

    assert (while_leased.status_code, while_leased.json()) == (503, RETRYABLE)
    assert (retry.status_code, retry.json()) == (200, ACCEPTED)
    assert len(harness.observed) == 1
    assert harness.delivery["status"] == "processed"


@pytest.mark.asyncio
async def test_event_still_being_processed_answers_503_without_writing(monkeypatch):
    harness = Harness(monkeypatch)
    raw = _fixture("customer_subscription_updated.json")
    harness.ledger.record(delivery_id="bwhd-in-flight", billing_group_id="bg-1", provider_event_id_hmac=_event_hmac(raw))

    response = await harness.post(raw)

    assert (response.status_code, response.json()) == (503, RETRYABLE)
    assert harness.observed == [] and harness.jobs == [] and harness.ledger.marks == []
    assert harness.delivery["status"] == "received"


def _event_hmac(raw: bytes) -> bytes:
    """The ledger key the route derives for this body."""

    module = _route_module()
    event = module.build_verified_provider_event(
        raw_body=raw,
        signature_header=_signed(raw),
        webhook_secret=json.loads((WEBHOOK_ROOT / "signature_headers.json").read_text(encoding="utf-8"))["fixture_secret"],
        event_hmac_secret=module._event_hmac_secret(),
        tolerance_seconds=300,
    )
    return event.event_id_hmac


@pytest.mark.asyncio
async def test_failed_purchase_write_answers_500_and_the_retry_records_the_purchase(monkeypatch):
    harness = Harness(monkeypatch)
    raw = _fixture("checkout_session_completed_payment.json")
    harness.fail_purchase_write = _database_down()

    failed = await harness.post(raw)

    assert (failed.status_code, failed.json()) == (500, RETRYABLE)
    assert harness.delivery["status"] == "failed" and harness.delivery["outcome"] == "fact_write_failed"
    assert harness.jobs == [], "no sync job can create a purchase that has no row yet"

    harness.fail_purchase_write = None
    retry = await harness.post(raw)

    assert (retry.status_code, retry.json()) == (200, ACCEPTED)
    [purchase] = harness.purchases
    assert purchase["status"] == "paid"
    assert harness.delivery["status"] == "processed"


@pytest.mark.asyncio
async def test_failed_refund_of_an_existing_purchase_also_queues_its_own_purchase_job(monkeypatch):
    harness = Harness(monkeypatch, lookup=PURCHASE_LOOKUP)
    harness.fail_purchase_write = _database_down()

    response = await harness.post(_fixture("charge_refunded.json"))

    assert response.status_code == 500
    [job] = harness.jobs
    assert job["job_type"] == "purchase" and job["purchase_id"] == "bpe-1"
    assert job["user_id"] == "usr-1" and job["billing_group_id"] == "bg-1"
    assert job["subscription_id"] is None
    assert harness.delivery["status"] == "failed"


@pytest.mark.asyncio
async def test_failed_subscription_write_with_a_queued_job_is_acknowledged_as_resync_required(monkeypatch):
    harness = Harness(monkeypatch, lookup=SUBSCRIPTION_LOOKUP)
    harness.fail_subscription_write = _database_down()
    raw = _fixture("customer_subscription_updated.json")

    response = await harness.post(raw)

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.delivery["status"] == "resync_required" and harness.delivery["outcome"] == "fact_write_failed"
    [job] = harness.jobs
    assert job["job_type"] == "subscription" and job["subscription_id"] == "bsubrow-1"

    # Not final: a resend repairs it without waiting for the job.
    harness.fail_subscription_write = None
    resent = await harness.post(raw)
    assert (resent.status_code, resent.json()) == (200, ACCEPTED)
    assert len(harness.observed) == 1 and harness.delivery["status"] == "processed"


@pytest.mark.asyncio
async def test_failed_write_of_a_new_subscription_queues_a_user_level_job(monkeypatch):
    harness = Harness(monkeypatch)
    harness.fail_subscription_write = _database_down()

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert response.status_code == 200
    [job] = harness.jobs
    # The subscription row was never created, so the job cannot reference it.
    assert job["job_type"] == "webhook_resync" and job["subscription_id"] is None
    assert harness.delivery["status"] == "resync_required"


@pytest.mark.asyncio
async def test_failed_subscription_write_without_a_job_answers_500(monkeypatch):
    harness = Harness(monkeypatch)
    harness.fail_subscription_write = _database_down()
    harness.fail_enqueue = _database_down()

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert (response.status_code, response.json()) == (500, RETRYABLE)
    assert harness.delivery["status"] == "failed" and harness.delivery["outcome"] == "fact_write_failed"


@pytest.mark.asyncio
async def test_write_refused_by_the_database_is_acknowledged_and_left_failed_for_a_resend(monkeypatch):
    """Stripe retrying an ownership conflict for three days cannot fix it; a resend after the repair can."""

    harness = Harness(monkeypatch)
    harness.fail_subscription_write = _procedure_rejection()
    raw = _fixture("customer_subscription_updated.json")

    response = await harness.post(raw)

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.delivery["status"] == "failed" and harness.delivery["outcome"] == "fact_write_rejected"
    assert harness.jobs == []

    harness.fail_subscription_write = None
    resent = await harness.post(raw)
    assert resent.json() == ACCEPTED and len(harness.observed) == 1
    assert harness.delivery["status"] == "processed"


@pytest.mark.asyncio
async def test_event_without_a_local_user_is_acknowledged_and_left_failed(monkeypatch):
    harness = Harness(monkeypatch, metadata_scope=None)

    response = await harness.post(_fixture("charge_dispute_created.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.delivery["status"] == "failed" and harness.delivery["outcome"] == "event_scope_unresolved"
    assert harness.purchases == [] and harness.jobs == []


@pytest.mark.asyncio
async def test_delivery_that_cannot_be_recorded_answers_500_and_processes_nothing(monkeypatch):
    harness = Harness(monkeypatch)

    def _ledger_down(**_kwargs):
        raise _database_down()

    monkeypatch.setattr(_route_module(), "record_webhook_delivery", _ledger_down)

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert (response.status_code, response.json()) == (500, RETRYABLE)
    assert harness.observed == [] and harness.jobs == []


@pytest.mark.asyncio
async def test_ignored_event_is_marked_ignored_and_evaluated_again_when_resent(monkeypatch):
    """`ignored` is not final: an event type enabled later is processed when the event is resent."""

    harness = Harness(monkeypatch)
    monkeypatch.setenv("STRIPE_ALLOWED_WEBHOOK_EVENTS", "invoice.paid")
    raw = _fixture("customer_subscription_updated.json")

    ignored = await harness.post(raw)

    assert ignored.json() == {"success": True, "status": "ignored_noop"}
    assert harness.delivery["status"] == "ignored" and harness.delivery["outcome"] == "event_type_disabled"
    assert harness.observed == []

    monkeypatch.setenv("STRIPE_ALLOWED_WEBHOOK_EVENTS", "invoice.paid,customer.subscription.updated")
    resent = await harness.post(raw)

    assert resent.json() == ACCEPTED
    assert len(harness.observed) == 1 and harness.delivery["status"] == "processed"


@pytest.mark.asyncio
async def test_event_type_api_auth_does_not_handle_is_marked_ignored(monkeypatch):
    harness = Harness(monkeypatch)

    response = await harness.post(_fixture("unsupported_customer_updated.json"))

    assert response.json() == {"success": True, "status": "ignored_noop"}
    assert harness.delivery["status"] == "ignored" and harness.delivery["outcome"] == "event_type_disabled"
    assert harness.observed == [] and harness.purchases == [] and harness.jobs == []


@pytest.mark.asyncio
async def test_late_purchase_event_set_aside_by_the_database_is_processed_not_failed(monkeypatch):
    harness = Harness(monkeypatch)
    harness.purchase_applied = 0

    response = await harness.post(_fixture("checkout_session_completed_payment.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert harness.delivery["status"] == "processed" and harness.delivery["outcome"] == "stale_observation_discarded"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("filename", "expected_status", "expected_ledger", "expected_jobs"),
    [
        ("customer_subscription_updated.json", 200, "resync_required", 1),
        ("checkout_session_completed_payment.json", 500, "failed", 0),
        ("charge_refunded.json", 500, "failed", 0),
    ],
)
async def test_classifier_failure_is_repaired_by_a_job_only_for_subscriptions(
    monkeypatch, filename, expected_status, expected_ledger, expected_jobs
):
    harness = Harness(monkeypatch)

    def _classifier_bug(**_kwargs):
        raise RuntimeError("classifier bug")

    monkeypatch.setattr(_route_module(), "classify_stripe_event", _classifier_bug)

    response = await harness.post(_fixture(filename))

    assert response.status_code == expected_status
    assert harness.delivery["status"] == expected_ledger and harness.delivery["outcome"] == "classifier_failed"
    assert len(harness.jobs) == expected_jobs


@pytest.mark.asyncio
async def test_failed_invoice_is_complete_once_the_subscription_stripe_holds_is_stored(monkeypatch):
    """The state comes from Stripe in the same request, so no job is needed to learn it."""

    harness = Harness(monkeypatch)
    harness.stripe.set(stripe_subscriptions.fixture_subscription(status="past_due"))
    harness.fail_enqueue = _database_down()

    response = await harness.post(_fixture("invoice_payment_failed.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    [observed] = harness.observed
    assert observed["normalized_status"] == "past_due"
    assert harness.jobs == []
    assert harness.delivery["status"] == "processed" and harness.delivery["outcome"] == "facts_written"


@pytest.mark.asyncio
async def test_unexpected_error_after_recording_marks_the_delivery_failed(monkeypatch):
    harness = Harness(monkeypatch)

    def _bug(*_args, **_kwargs):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(_route_module(), "_event_type_enabled", _bug)

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert (response.status_code, response.json()) == (500, RETRYABLE)
    assert harness.delivery["status"] == "failed" and harness.delivery["outcome"] == "processing_error"


@pytest.mark.asyncio
async def test_outcome_that_cannot_be_recorded_does_not_change_the_answer(monkeypatch):
    harness = Harness(monkeypatch)

    def _mark_down(**_kwargs):
        raise _database_down()

    monkeypatch.setattr(_route_module(), "mark_webhook_delivery", _mark_down)

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    assert len(harness.observed) == 1
    # Still unfinished: the same event is accepted again once the lease runs out.
    assert harness.delivery["status"] == "received"


@pytest.mark.asyncio
async def test_subscription_event_without_a_usable_customer_falls_back_to_a_job(monkeypatch):
    harness = Harness(monkeypatch)

    def _customer_down(**_kwargs):
        raise _database_down()

    monkeypatch.setattr(_route_module(), "upsert_customer", _customer_down)

    response = await harness.post(_fixture("customer_subscription_updated.json"))

    assert response.status_code == 200
    assert harness.observed == [] and len(harness.jobs) == 1
    assert harness.delivery["status"] == "resync_required" and harness.delivery["outcome"] == "customer_unavailable"


@pytest.mark.asyncio
async def test_purchase_is_recorded_even_when_its_customer_cannot_be_stored(monkeypatch):
    harness = Harness(monkeypatch)

    def _customer_rejected(**_kwargs):
        raise _procedure_rejection()

    monkeypatch.setattr(_route_module(), "upsert_customer", _customer_rejected)

    response = await harness.post(_fixture("checkout_session_completed_payment.json"))

    assert (response.status_code, response.json()) == (200, ACCEPTED)
    [purchase] = harness.purchases
    assert purchase["customer_id"] is None and purchase["status"] == "paid"
    assert harness.delivery["status"] == "processed"
