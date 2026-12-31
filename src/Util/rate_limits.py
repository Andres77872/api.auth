"""Every rate limit in force, with the value in use and where it comes from.

The values are read from the policies that the limiters load, so this list cannot
disagree with what they enforce. It leaves out `sync_retry`, which no route checks, and
the Patreon signature alert, which marks health as degraded and refuses nothing.
"""

from __future__ import annotations

import os
from typing import Any

from src.mcp_auth import limits as mcp
from src.mcp_auth.approvals import APPROVAL_TTL, MAX_PENDING
from src.Util.auth_constants import BILLING_RATE_LIMIT_ENV_NAMES, PATREON_RATE_LIMIT_ENV_NAMES
from src.Util.email.rate_limit import ONE_DAY_SECONDS, ONE_HOUR_SECONDS, RateLimitPolicy
from src.Util.oauth_rate_limit import load_oauth_rate_limit_policy
from src.Util.password_work import load_password_work_policy
from src.Util.patreon.outbound import provider_windows
from src.Util.patreon.rate_limit import _IP_DIMENSION_MULTIPLIER, load_patreon_rate_limit_policy
from src.Util.stripe.rate_limit import load_stripe_rate_limit_policy

_PER_IP = f"each client IP gets {_IP_DIMENSION_MULTIPLIER} times the limit"
_PATREON = {
    "link_request": f"each user and email hint; {_PER_IP}",
    "proof_request": f"each user and recipient; {_PER_IP}",
    "proof_consume": f"each user and proof link; {_PER_IP}",
    "unlink": f"each user; {_PER_IP}",
    "status": f"each user; {_PER_IP}",
    "s2s": "user, calling service and client IP",
    "webhook_signature_failure": "client IP, invalid signatures only",
    "sync_enqueue": "job kind and user",
}
_PATREON_PROVIDER = {
    "api_client": "whole service, calls to Patreon",
    "api_access_token": "whole service, calls to Patreon with the creator token",
    "api_edge_4xx": "whole service, calls that Patreon refused",
}
_BILLING = {
    "s2s": "user, project, calling service and client IP",
    "checkout": "user, project, purchase intent and client IP",
    "portal": "user, project and client IP",
    "resync": "user, project, reason and client IP",
}
_MCP = {
    "request": "user and client application, every authenticated request",
    "read": "user and client application, tool listings and reads",
    "write": "user and client application, change requests",
    "apply": "user and client application, approved changes",
}


def _is_source(variable: str | None, value: int) -> bool:
    """A variable that is unreadable or out of range leaves the code's value in use."""
    try:
        return variable is not None and int(os.environ[variable]) == value
    except (KeyError, ValueError):
        return False


def _value(value: int, variable: str | None) -> dict[str, Any]:
    return {"value": value, "source": "env" if _is_source(variable, value) else "code", "variable": variable}


def _limit(name: str, counted_by: str, limit: int, window: int | None,
           limit_variable: str | None = None, window_variable: str | None = None) -> dict[str, Any]:
    return {
        "name": name,
        "counted_by": counted_by,
        "limit": _value(limit, limit_variable),
        "window_seconds": None if window is None else _value(window, window_variable),
    }


def _password_work() -> list[dict[str, Any]]:
    policy = load_password_work_policy()
    prefix = "AUTH_PASSWORD_WORK_"
    window = policy.window_seconds, prefix + "WINDOW_SECONDS"
    return [
        _limit("password_work.global", "whole service, all public password routes together",
               policy.global_limit, window[0], prefix + "GLOBAL_LIMIT", window[1]),
        _limit("password_work.ip", "client IP", policy.ip_limit, window[0], prefix + "IP_LIMIT", window[1]),
        _limit("password_work.concurrent", "API process, jobs running at once",
               policy.concurrency, None, prefix + "CONCURRENCY"),
    ]


def _email_and_login() -> list[dict[str, Any]]:
    policy = RateLimitPolicy()
    login, change, email = "EMAIL_LOGIN_", "AUTH_CHANGE_PASSWORD_", "EMAIL_"
    return [
        _limit("login.identifier_failures", "client IP and identifier, failed logins only",
               policy.login_identifier_failure_limit, policy.login_identifier_failure_window_seconds,
               login + "IDENTIFIER_FAILURE_LIMIT", login + "IDENTIFIER_FAILURE_WINDOW_SECONDS"),
        _limit("login.account_failures", "identifier from any IP, failed logins only",
               policy.login_account_failure_limit, policy.login_account_failure_window_seconds,
               login + "ACCOUNT_FAILURE_LIMIT", login + "ACCOUNT_FAILURE_WINDOW_SECONDS"),
        _limit("change_password.failures", "user and client IP, wrong current password only",
               policy.change_password_failure_limit, policy.change_password_failure_window_seconds,
               change + "FAILURE_LIMIT", change + "FAILURE_WINDOW_SECONDS"),
        _limit("change_password.user", "user",
               policy.change_password_user_hourly_limit, ONE_HOUR_SECONDS, change + "USER_HOURLY_LIMIT"),
        _limit("change_password.session", "session",
               policy.change_password_session_hourly_limit, ONE_HOUR_SECONDS, change + "SESSION_HOURLY_LIMIT"),
        _limit("change_password.ip", "client IP",
               policy.change_password_ip_hourly_limit, ONE_HOUR_SECONDS, change + "IP_HOURLY_LIMIT"),
        _limit("email.send_recipient_hour", "recipient and kind of email",
               policy.send_recipient_hourly_limit, ONE_HOUR_SECONDS, email + "SEND_RECIPIENT_HOURLY_LIMIT"),
        _limit("email.send_recipient_day", "recipient and kind of email",
               policy.send_recipient_daily_limit, ONE_DAY_SECONDS, email + "SEND_RECIPIENT_DAILY_LIMIT"),
        _limit("email.send_user", "user and kind of email",
               policy.send_user_hourly_limit, ONE_HOUR_SECONDS, email + "SEND_USER_HOURLY_LIMIT"),
        _limit("email.send_ip", "client IP and kind of email",
               policy.send_ip_hourly_limit, ONE_HOUR_SECONDS, email + "SEND_IP_HOURLY_LIMIT"),
        _limit("email.consume_link", "email link",
               policy.consume_lookup_hourly_limit, ONE_HOUR_SECONDS, email + "CONSUME_LOOKUP_HOURLY_LIMIT"),
        _limit("email.consume_ip", "client IP and kind of email",
               policy.consume_ip_hourly_limit, ONE_HOUR_SECONDS, email + "CONSUME_IP_HOURLY_LIMIT"),
        _limit("email.resend_cooldown", "recipient and kind of email",
               1, policy.resend_cooldown_seconds, None, email + "RESEND_COOLDOWN_SECONDS"),
    ]


def _oauth() -> list[dict[str, Any]]:
    policy = load_oauth_rate_limit_policy()
    # The MCP authorization server has no variables of its own: it uses the start values.
    buckets = (
        ("start", "start", "client network and sign-in attempt"),
        ("callback", "callback", "client network and sign-in attempt"),
        ("state_consume", "state_consume", "client network and sign-in attempt"),
        ("sub_collision", "sub_collision", "provider account and client network"),
        ("unlink", "unlink", "user and client network"),
        ("mcp_authorization", "start", "client network; authorization, consent and invalid introspection count apart"),
        ("mcp_token_failures", "start", "client network, invalid token requests only"),
        ("mcp_token_grants", "start", "user and client application, token requests"),
    )
    return [
        _limit(f"oauth.{name}", counted_by,
               getattr(policy, f"{bucket}_limit"), getattr(policy, f"{bucket}_window_seconds"),
               f"OAUTH_{bucket.upper()}_RATE_LIMIT", f"OAUTH_{bucket.upper()}_RATE_WINDOW_SECONDS")
        for name, bucket, counted_by in buckets
    ]


def _mcp() -> list[dict[str, Any]]:
    return [
        _limit("mcp.failures", "client network, failed or missing credentials only", mcp.MCP_FAILURES_PER_MINUTE, 60),
        *(_limit(f"mcp.{budget}", _MCP[budget], limit, 60) for budget, limit in mcp.BUDGETS.items()),
        _limit("mcp.open_approvals", "user and client application, open at once", MAX_PENDING, APPROVAL_TTL),
    ]


def _patreon() -> list[dict[str, Any]]:
    policy = load_patreon_rate_limit_policy()
    provider = provider_windows()
    return [
        *(_limit(f"patreon.{bucket}", counted_by, policy.bucket_limit(bucket), policy.bucket_window_seconds(bucket),
                 *PATREON_RATE_LIMIT_ENV_NAMES[bucket]) for bucket, counted_by in _PATREON.items()),
        *(_limit(f"patreon.{bucket}", counted_by, *provider[bucket], *PATREON_RATE_LIMIT_ENV_NAMES[bucket])
          for bucket, counted_by in _PATREON_PROVIDER.items()),
    ]


def _billing() -> list[dict[str, Any]]:
    policy = load_stripe_rate_limit_policy()
    return [
        *(_limit(f"billing.{bucket}", counted_by, policy.bucket_limit(bucket), policy.bucket_window_seconds(bucket),
                 *BILLING_RATE_LIMIT_ENV_NAMES[bucket]) for bucket, counted_by in _BILLING.items()),
        _limit("stripe.webhook_signature_failure", "client IP and event type, invalid signatures only",
               policy.webhook_signature_failure_limit, policy.webhook_signature_failure_window_seconds,
               *BILLING_RATE_LIMIT_ENV_NAMES["stripe_webhook_signature_failure"]),
        _limit("stripe.webhook_replay", "Stripe event and client IP",
               policy.webhook_replay_limit, policy.webhook_replay_window_seconds),
    ]


def rate_limits_in_use() -> dict[str, Any]:
    """The limits this process applies, and the variables behind the ones that are set."""
    limits = [*_password_work(), *_email_and_login(), *_oauth(), *_mcp(), *_patreon(), *_billing()]
    values = [value for entry in limits for value in (entry["limit"], entry["window_seconds"])
              if value and value["variable"]]
    in_use = {value["variable"] for value in values if value["source"] == "env"}
    present = {value["variable"] for value in values if os.environ.get(value["variable"], "").strip()}
    return {
        "limits": limits,
        "variables_in_use": sorted(in_use),
        "variables_ignored": sorted(present - in_use),
    }
