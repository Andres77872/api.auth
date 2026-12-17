"""Limits on the Stripe read the webhook makes while Stripe waits for its answer.

Stripe waits for the webhook's response and holds the Checkout redirect up to 10 seconds
for it. The read of a subscription therefore gets one attempt and a short HTTP timeout;
past it the event goes to a sync job. The SDK's own defaults (80 seconds, two retries)
would hold the request for minutes.
"""

from __future__ import annotations

import importlib
from typing import Any

import pytest

from src.Util import auth_constants as constants
from src.Util.stripe.account import StripeAccountSecrets, get_stripe_client_for_group
from src.Util.stripe.client import StripeBillingClient
from src.Util.stripe.config import load_stripe_config


FAKE_KEY = "sk_test_unit_only_not_a_real_key"


def _requestor(client: StripeBillingClient) -> Any:
    return client.sdk_client._requestor


def test_client_given_a_timeout_makes_http_calls_with_it_and_without_retries():
    client = StripeBillingClient(secret_key=FAKE_KEY, timeout_seconds=3, max_network_retries=0)

    assert _requestor(client)._client._timeout == 3
    assert _requestor(client)._options.max_network_retries == 0


def test_client_without_a_timeout_keeps_the_sdk_defaults():
    """The worker and the S2S routes are not waiting on Stripe's webhook timer."""

    client = StripeBillingClient(secret_key=FAKE_KEY)

    assert _requestor(client)._client._timeout == 80
    assert _requestor(client)._options.max_network_retries == 2


def test_group_client_passes_the_limits_it_is_given():
    secrets = StripeAccountSecrets(billing_group_id="bg-1", billing_group_hash="bgh-1", secret_key=FAKE_KEY)

    limited = get_stripe_client_for_group(
        billing_group_id="bg-1", decryption_keys_by_id={}, secrets=secrets, timeout_seconds=3, max_network_retries=0
    )
    default = get_stripe_client_for_group(billing_group_id="bg-1", decryption_keys_by_id={}, secrets=secrets)

    assert (limited.timeout_seconds, limited.max_network_retries) == (3, 0)
    assert (default.timeout_seconds, default.max_network_retries) == (None, 2)


def test_webhook_reads_the_subscription_with_the_groups_key_one_attempt_and_the_short_timeout(monkeypatch):
    module = importlib.import_module("src.routes.stripe_webhooks")
    built: list[dict[str, Any]] = []

    class _Client:
        def retrieve_subscription(self, subscription_id: str) -> dict[str, Any]:
            return {"id": subscription_id, "object": "subscription", "status": "active"}

    def _client_for_group(**kwargs: Any) -> _Client:
        built.append(kwargs)
        return _Client()

    monkeypatch.setattr(module, "get_stripe_client_for_group", _client_for_group)
    stripe_config = load_stripe_config(env={})

    subscription = module._read_subscription_from_stripe(
        billing_group_id="bg-1", subscription_id="sub_test_read_limits", stripe_config=stripe_config
    )

    assert subscription["id"] == "sub_test_read_limits"
    [call] = built
    assert call["billing_group_id"] == "bg-1"
    assert call["stripe_global_config"] is stripe_config
    assert call["timeout_seconds"] == constants.STRIPE_WEBHOOK_SUBSCRIPTION_READ_TIMEOUT_SECONDS == 3
    assert call["max_network_retries"] == 0


def test_read_limits_leave_time_to_answer_stripe():
    timeout = constants.STRIPE_WEBHOOK_SUBSCRIPTION_READ_TIMEOUT_SECONDS
    deadline = constants.STRIPE_WEBHOOK_SUBSCRIPTION_READ_DEADLINE_SECONDS

    # The whole step ends after the HTTP call can, and well inside the 10 seconds Stripe
    # holds the Checkout redirect for.
    assert 0 < timeout < deadline <= 5
    assert constants.STRIPE_WEBHOOK_SUBSCRIPTION_READ_MAX_THREADS == 8


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({}, True),
        ({"STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED": "true"}, True),
        ({"STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED": "false"}, False),
        ({"STRIPE_WEBHOOK_SUBSCRIPTION_READ_ENABLED": "0"}, False),
    ],
    ids=["unset", "true", "false", "zero"],
)
def test_webhook_reads_from_stripe_unless_the_setting_turns_it_off(env, expected):
    assert load_stripe_config(env=env).webhook_subscription_read_enabled is expected
