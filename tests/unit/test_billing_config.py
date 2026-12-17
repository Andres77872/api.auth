"""Billing configuration keeps only settings that change behavior."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.Util import auth_constants as constants
from src.Util.billing import config as billing_config
from src.Util.billing.config import load_billing_config, validate_billing_readiness


_READY_ENV = {
    "BILLING_ENABLED": "true",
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


def test_without_return_urls_billing_is_ready_but_checkout_and_portal_are_not():
    """Checkout and portal are per-group capabilities; the admin API refuses to turn them on without return URLs."""

    readiness = validate_billing_readiness(load_billing_config(env=_READY_ENV))

    assert readiness.ready is True and readiness.missing == []
    assert (readiness.checkout_ready, readiness.portal_ready) == (False, False)
    assert (readiness.s2s_ready, readiness.sync_ready) == (True, True)

    allowed = validate_billing_readiness(
        load_billing_config(env={**_READY_ENV, "BILLING_RETURN_URL_ALLOWLIST": "https://app.example.test"})
    )
    assert (allowed.checkout_ready, allowed.portal_ready) == (True, True)


def test_s2s_is_ready_only_with_its_bearer():
    env = {name: value for name, value in _READY_ENV.items() if name != "BILLING_S2S_BEARER_TOKEN"}

    readiness = validate_billing_readiness(load_billing_config(env=env))

    assert readiness.ready is True and readiness.s2s_ready is False


@pytest.mark.parametrize(
    "missing_name",
    ["BILLING_ID_HMAC_SECRET", "BILLING_PROVIDER_REF_ENCRYPTION_KEY", "BILLING_PROVIDER_REF_ENCRYPTION_KEY_ID"],
)
def test_billing_on_requires_what_every_group_needs(missing_name):
    env = {name: value for name, value in _READY_ENV.items() if name != missing_name}

    readiness = validate_billing_readiness(load_billing_config(env=env))

    assert readiness.ready is False and readiness.missing == [missing_name]


def test_billing_enabled_is_the_only_kill_switch():
    assert constants.BILLING_KILL_SWITCH_ENV_NAMES == ("BILLING_ENABLED",)
    assert load_billing_config(env={}).disabled is True
    assert load_billing_config(env={"BILLING_ENABLED": "true"}).disabled is False


@pytest.mark.parametrize("value", ["true", "false"])
def test_retired_capability_switches_change_nothing(value):
    """Turning a capability on or off is the billing group's own flag; old switches in an env file are ignored."""

    retired = {name: value for name in constants.BILLING_IGNORED_FLAG_ENV_NAMES}

    assert load_billing_config(env={**_READY_ENV, **retired}) == load_billing_config(env=_READY_ENV)
    assert load_billing_config(env=retired).disabled is True
    on = validate_billing_readiness(load_billing_config(env={**_READY_ENV, **retired}))
    assert (on.ready, on.missing, on.sync_ready) == (True, [], True)


def test_retired_switches_left_in_the_environment_are_reported_by_name():
    env = {"BILLING_ENABLED": "true", "STRIPE_WEBHOOKS_ENABLED": "false", "BILLING_SYNC_ENABLED": "true", "STRIPE_SYNC_ENABLED": ""}

    assert billing_config.ignored_billing_flags_present(env) == ["BILLING_SYNC_ENABLED", "STRIPE_WEBHOOKS_ENABLED"]
    assert billing_config.ignored_billing_flags_present({"BILLING_ENABLED": "true"}) == []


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

