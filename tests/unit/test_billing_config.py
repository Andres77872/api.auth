"""Billing configuration keeps only settings that change behavior."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.Util import auth_constants as constants
from src.Util.billing import config as billing_config
from src.Util.billing.config import load_billing_config, validate_billing_readiness


_READY_ENV = {
    "BILLING_ENABLED": "true",
    "BILLING_S2S_ENABLED": "true",
    "BILLING_SYNC_ENABLED": "true",
    "BILLING_S2S_BEARER_TOKEN": "bearer",
    "BILLING_ID_HMAC_SECRET": "hmac-secret",
    "BILLING_PROVIDER_REF_ENCRYPTION_KEY": "key",
    "BILLING_PROVIDER_REF_ENCRYPTION_KEY_ID": "key-1",
}


def test_a_leftover_raw_capture_flag_no_longer_changes_readiness():
    """The flag only made readiness demand a key for a capture path that never existed."""

    config = load_billing_config(env={**_READY_ENV, "BILLING_RAW_PAYLOAD_CAPTURE_ENABLED": "true"})

    readiness = validate_billing_readiness(config)

    assert readiness.ready is True
    assert not [name for name in readiness.missing if "RAW_PAYLOAD" in name]


def test_checkout_without_return_url_allowlist_is_not_ready():
    config = load_billing_config(env={**_READY_ENV, "BILLING_CHECKOUT_ENABLED": "true"})

    readiness = validate_billing_readiness(config)

    assert readiness.ready is False
    assert "BILLING_RETURN_URL_ALLOWLIST" in readiness.missing


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({}, False),
        ({"BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION": ""}, False),
        ({"BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION": "false"}, False),
        ({"BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION": "true"}, True),
        ({"BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION": "1"}, True),
    ],
)
def test_second_subscription_refusal_is_off_unless_turned_on(env, expected):
    """Off by default: consumers have to handle the `409` before it is produced."""

    assert load_billing_config(env=env).checkout_reject_second_subscription is expected


def test_second_subscription_refusal_is_not_a_kill_switch_and_does_not_change_readiness():
    name = billing_config.BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION_ENV

    assert name == constants.BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION_ENV
    assert constants.DEFAULT_BILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION is False
    assert name not in constants.BILLING_KILL_SWITCH_ENV_NAMES
    on = validate_billing_readiness(load_billing_config(env={**_READY_ENV, name: "true"}))
    off = validate_billing_readiness(load_billing_config(env=_READY_ENV))
    assert (on.ready, on.missing) == (off.ready, off.missing)


def test_env_example_ships_the_second_subscription_refusal_turned_off():
    """Copying the template must not start refusing Checkouts before consumers are ready."""

    template = (Path(__file__).resolve().parents[2] / ".env.example").read_text(encoding="utf-8")

    assert "\nBILLING_CHECKOUT_REJECT_SECOND_SUBSCRIPTION=false\n" in template

