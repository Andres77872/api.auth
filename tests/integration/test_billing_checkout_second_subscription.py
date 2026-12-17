"""A subscription Checkout for a user who already has a subscription is refused before anything is created.

Only one live subscription per user and billing group can be stored. A second one is
charged by Stripe and its facts cannot be written, so the user pays twice and keeps the
old plan. With `BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION` on, the Checkout route reads
the stored status first and answers `409` with `error_code` `EXT_8216`, before it stores
an intent or asks Stripe for a session.

The database and Stripe are doubles here: these tests pin what the route asks for and
what it answers. What the database does with a second subscription is covered on real
MySQL in `test_billing_subscription_slot_real_db.py`.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from src.Util.billing.status import NORMALIZED_SUBSCRIPTION_STATUSES, SUBSCRIPTION_STATUSES_HOLDING_A_PLAN
from src.Util.error_handler import ErrorCode
from tests.integration.test_billing_s2s import (
    CHECKOUT_PATH,
    PROJECT_HASH,
    RETURN_ORIGIN,
    S2S_TOKEN,
    USER_HASH,
    _auth_headers,
    _billing_client,
    _checkout_body,
    _patch_ready_group,
)

FLAG = "BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION"
REFUSAL = {
    "success": False,
    "message": "The user already has a subscription in this billing group.",
    "error_code": "EXT_8216",
}
# The body every other S2S refusal has, the idempotency conflict included.
NEUTRAL_REFUSAL = {"success": False, "message": "Request could not be processed."}
HOLDING = sorted(SUBSCRIPTION_STATUSES_HOLDING_A_PLAN)
NOT_HOLDING = sorted(set(NORMALIZED_SUBSCRIPTION_STATUSES) - SUBSCRIPTION_STATUSES_HOLDING_A_PLAN)


def _credit_body() -> dict:
    return {
        "project_hash": PROJECT_HASH,
        "provider": "stripe",
        "intent_type": "credit_purchase",
        "price_ref": {"ref_type": "lookup_key", "value": "credits_small"},
        "credit_product_code": "credits_small",
        "success_url": "https://app.example.test/billing/success",
        "cancel_url": "https://app.example.test/billing/cancel",
    }


@pytest.fixture
def checkout(monkeypatch):
    """The Checkout route with the flag on. `stored` is what the database holds for the user."""

    for name in ("BILLING_ENABLED", "BILLING_S2S_ENABLED", "BILLING_CHECKOUT_ENABLED",
                 "STRIPE_BILLING_ENABLED", "STRIPE_CHECKOUT_ENABLED", FLAG):
        monkeypatch.setenv(name, "true")
    monkeypatch.setenv("BILLING_S2S_BEARER_TOKEN", S2S_TOKEN)
    monkeypatch.setenv("BILLING_RETURN_URL_ALLOWLIST", RETURN_ORIGIN)
    route = _patch_ready_group(monkeypatch)
    monkeypatch.setattr(route, "_IDEMPOTENCY_CACHE", {})
    seen = SimpleNamespace(status_reads=[], intents=[], sessions=[], stored={"status": "free"}, read_error=None)

    def current_status(**kwargs):
        seen.status_reads.append(kwargs)
        if seen.read_error is not None:
            raise seen.read_error
        return seen.stored

    def begin_intent(**kwargs):
        seen.intents.append(kwargs)
        return {"checkout_intent_id": "bci-test", "intent_status": "created"}

    create_session = route.create_checkout_session

    def recorded_session(**kwargs):
        seen.sessions.append(kwargs["intent"].intent_type)
        return create_session(**kwargs)

    monkeypatch.setattr(route, "get_current_by_user_project", current_status)
    monkeypatch.setattr(route, "begin_checkout_intent", begin_intent)
    monkeypatch.setattr(route, "create_checkout_session", recorded_session)
    return seen


async def _post(body: dict, *, idem: str = "idem-second-subscription", headers: dict | None = None):
    async with _billing_client() as client:
        return await client.post(CHECKOUT_PATH, headers=headers or _auth_headers(idem=idem), json=body)


def test_statuses_that_refuse_are_the_ones_stripe_still_bills():
    """Not `incomplete`: a user whose first payment failed has to be able to try again."""

    assert HOLDING == ["active", "past_due", "paused", "trialing", "unpaid"]
    assert ErrorCode.BILLING_SUBSCRIPTION_ALREADY_ACTIVE.value == REFUSAL["error_code"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", HOLDING)
async def test_subscription_checkout_is_refused_while_the_user_has_a_subscription(checkout, status):
    checkout.stored = {"status": status, "plan_code": "magic_worlds_plus"}

    response = await _post(_checkout_body())

    assert response.status_code == 409, response.text
    assert response.json() == REFUSAL
    assert checkout.status_reads == [{"user_hash": USER_HASH, "project_hash": PROJECT_HASH, "provider": "stripe"}]
    assert checkout.intents == [], "no Checkout intent may be stored for a refused Checkout"
    assert checkout.sessions == [], "Stripe must not be asked for a session"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", NOT_HOLDING)
async def test_subscription_checkout_goes_through_when_no_subscription_is_being_billed(checkout, status):
    """`canceled` and `incomplete` are the cases the plan-change flow depends on."""

    checkout.stored = {"status": status}

    response = await _post(_checkout_body())

    assert response.status_code == 202, response.text
    assert response.json()["subscription_ref"].startswith("bsub-")
    assert len(checkout.intents) == 1 and checkout.sessions == ["subscription"]


@pytest.mark.asyncio
async def test_subscription_checkout_goes_through_for_a_user_with_no_billing_row(checkout):
    checkout.stored = None

    response = await _post(_checkout_body())

    assert response.status_code == 202, response.text
    assert checkout.sessions == ["subscription"]


@pytest.mark.asyncio
async def test_stored_status_is_compared_without_case_or_padding(checkout):
    checkout.stored = {"status": " Active "}

    assert (await _post(_checkout_body())).json() == REFUSAL


@pytest.mark.asyncio
async def test_credit_purchase_is_not_affected_by_a_subscription(checkout):
    checkout.stored = {"status": "active"}

    response = await _post(_credit_body())

    assert response.status_code == 202, response.text
    assert response.json()["purchase_ref"].startswith("bpur-")
    assert checkout.status_reads == [], "a credit purchase does not need the subscription status"
    assert checkout.sessions == ["credit_purchase"]


@pytest.mark.asyncio
@pytest.mark.parametrize("flag_value", [None, "false", "0", ""])
async def test_with_the_flag_off_a_second_subscription_checkout_is_created_as_before(checkout, monkeypatch, flag_value):
    if flag_value is None:
        monkeypatch.delenv(FLAG)
    else:
        monkeypatch.setenv(FLAG, flag_value)
    checkout.stored = {"status": "active"}

    response = await _post(_checkout_body())

    assert response.status_code == 202, response.text
    assert checkout.status_reads == [], "the status is not read while the flag is off"
    assert checkout.sessions == ["subscription"]


@pytest.mark.asyncio
async def test_checkout_is_refused_when_the_status_cannot_be_read(checkout):
    """An unknown status is not "no subscription": the user could be charged twice."""

    checkout.read_error = RuntimeError("database is down")

    response = await _post(_checkout_body())

    assert response.status_code == 503, response.text
    assert response.json() == NEUTRAL_REFUSAL
    assert checkout.intents == [] and checkout.sessions == []


@pytest.mark.asyncio
async def test_refusal_can_be_told_apart_from_the_idempotency_conflict(checkout):
    """Both are `409`. Only the second-subscription refusal carries `error_code`."""

    first = await _post(_checkout_body(), idem="idem-same-key")
    conflict = await _post({**_checkout_body(), "tier_code": "another_tier"}, idem="idem-same-key")
    checkout.stored = {"status": "active"}
    refused = await _post(_checkout_body(), idem="idem-another-key")

    assert first.status_code == 202, first.text
    assert (conflict.status_code, conflict.json()) == (409, NEUTRAL_REFUSAL)
    assert (refused.status_code, refused.json()) == (409, REFUSAL)


@pytest.mark.asyncio
async def test_repeated_request_after_the_user_subscribed_gets_the_refusal_not_the_used_session(checkout):
    """Same key and body as the Checkout the user has paid: the stored session is of no use any more."""

    first = await _post(_checkout_body(), idem="idem-paid-checkout")
    replay_before_paying = await _post(_checkout_body(), idem="idem-paid-checkout")
    checkout.stored = {"status": "active"}
    replay_after_paying = await _post(_checkout_body(), idem="idem-paid-checkout")

    assert first.status_code == 202, first.text
    assert replay_before_paying.status_code == 200
    assert replay_before_paying.json()["url"] == first.json()["url"]
    assert (replay_after_paying.status_code, replay_after_paying.json()) == (409, REFUSAL)
    assert checkout.sessions == ["subscription"], "only the first request reaches Stripe"


@pytest.mark.asyncio
async def test_request_without_the_bearer_never_reaches_the_status_read(checkout):
    checkout.stored = {"status": "active"}

    response = await _post(_checkout_body(), headers={"User-Agent": "second-subscription-test"})

    assert response.status_code == 401
    assert "error_code" not in response.json(), "an unauthenticated caller must not learn the user has a subscription"
    assert checkout.status_reads == []


@pytest.mark.asyncio
async def test_invalid_request_is_rejected_before_the_status_read(checkout):
    checkout.stored = {"status": "active"}
    body = {**_checkout_body(), "success_url": "https://evil.example.test/steal"}

    response = await _post(body)

    assert response.status_code == 422, response.text
    assert checkout.status_reads == []
