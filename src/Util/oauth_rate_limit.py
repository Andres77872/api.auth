"""Redis fixed-window rate limits for Google OAuth abuse controls.

Trace: `.dev/sdd/changes/google-oauth-login/tasks.md` task 6.2.

The implementation mirrors ``EmailRateLimiter``: non-PII bucket keys, Redis
``INCR`` + ``EXPIRE`` fixed windows, and fail-closed behavior by default. Config
is loaded lazily; this module does not import Redis/db_config at import time.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any, Mapping

from src.Util.auth_constants import OAUTH_CALLBACK_RATE_LIMIT_ENV, OAUTH_CALLBACK_RATE_PREFIX, OAUTH_CALLBACK_RATE_WINDOW_SECONDS_ENV, OAUTH_START_RATE_LIMIT_ENV, OAUTH_START_RATE_PREFIX, OAUTH_START_RATE_WINDOW_SECONDS_ENV, OAUTH_STATE_CONSUME_RATE_LIMIT_ENV, OAUTH_STATE_CONSUME_RATE_PREFIX, OAUTH_STATE_CONSUME_RATE_WINDOW_SECONDS_ENV, OAUTH_SUB_COLLISION_RATE_LIMIT_ENV, OAUTH_SUB_COLLISION_RATE_PREFIX, OAUTH_SUB_COLLISION_RATE_WINDOW_SECONDS_ENV, OAUTH_UNLINK_RATE_LIMIT_ENV, OAUTH_UNLINK_RATE_PREFIX, OAUTH_UNLINK_RATE_WINDOW_SECONDS_ENV
from src.Util.client_network import client_network


redis_client = None

# Protect OAuth entry points and MCP token operations from repeated attempts.
DEFAULT_START_LIMIT = 20
DEFAULT_START_WINDOW_SECONDS = 60


class OAuthRateLimitExceeded(RuntimeError):
    """Raised when an OAuth bucket exceeds its configured limit."""

    def __init__(self, *, bucket: str, retry_after: int, limit: int, key: str | None = None) -> None:
        self.bucket = bucket
        self.retry_after = max(1, int(retry_after or 1))
        self.limit = int(limit)
        self.key = key
        super().__init__(f"OAuth rate limit exceeded for {bucket}; retry after {self.retry_after}s")


@dataclass(frozen=True)
class OAuthRateLimitDecision:
    allowed: bool
    bucket: str
    retry_after: int = 0
    remaining: int | None = None
    degraded: bool = False


@dataclass(frozen=True)
class OAuthRateLimitPolicy:
    start_limit: int = DEFAULT_START_LIMIT
    start_window_seconds: int = DEFAULT_START_WINDOW_SECONDS
    callback_limit: int = 30
    callback_window_seconds: int = 60
    state_consume_limit: int = 60
    state_consume_window_seconds: int = 60
    sub_collision_limit: int = 10
    sub_collision_window_seconds: int = 300
    unlink_limit: int = 10
    unlink_window_seconds: int = 300
    fail_closed_on_redis_error: bool = True


def _default_redis_client():
    global redis_client
    if redis_client is not None:
        return redis_client
    from src.Util.db_config import redis_client as configured_redis_client

    redis_client = configured_redis_client
    return configured_redis_client


def _env_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        return max(1, int(str(raw).strip()))
    except ValueError:
        return default


def load_oauth_rate_limit_policy(*, env: Mapping[str, str] | None = None) -> OAuthRateLimitPolicy:
    """Load OAuth rate policy from documented env names and feature config."""

    values = env if env is not None else os.environ
    from src.Util.oauth.settings import load_oauth_settings

    oauth_config = load_oauth_settings(env=values)
    return OAuthRateLimitPolicy(
        start_limit=_env_int(values, OAUTH_START_RATE_LIMIT_ENV, DEFAULT_START_LIMIT),
        start_window_seconds=_env_int(values, OAUTH_START_RATE_WINDOW_SECONDS_ENV, DEFAULT_START_WINDOW_SECONDS),
        callback_limit=_env_int(values, OAUTH_CALLBACK_RATE_LIMIT_ENV, 30),
        callback_window_seconds=_env_int(values, OAUTH_CALLBACK_RATE_WINDOW_SECONDS_ENV, 60),
        state_consume_limit=_env_int(values, OAUTH_STATE_CONSUME_RATE_LIMIT_ENV, 60),
        state_consume_window_seconds=_env_int(values, OAUTH_STATE_CONSUME_RATE_WINDOW_SECONDS_ENV, 60),
        sub_collision_limit=_env_int(values, OAUTH_SUB_COLLISION_RATE_LIMIT_ENV, 10),
        sub_collision_window_seconds=_env_int(values, OAUTH_SUB_COLLISION_RATE_WINDOW_SECONDS_ENV, 300),
        unlink_limit=_env_int(values, OAUTH_UNLINK_RATE_LIMIT_ENV, 10),
        unlink_window_seconds=_env_int(values, OAUTH_UNLINK_RATE_WINDOW_SECONDS_ENV, 300),
        fail_closed_on_redis_error=oauth_config.fail_closed_on_redis_error,
    )


def _digest(value: Any) -> str:
    material = str(value if value is not None else "").strip().lower()
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def _client_digest(ip_address: Any) -> str:
    return _digest(client_network(ip_address))


def _bucket_key(prefix: str, bucket: str, *parts: Any, scope: str | None = None) -> str:
    """Build a hashed bucket key.

    ``scope`` carries the project/connection dimension so one tenant's traffic
    cannot exhaust another's budget. It is appended only when provided, which
    keeps keys for un-scoped callers unchanged.
    """

    values = [bucket, *[str(part if part is not None else "") for part in parts]]
    if scope:
        values.append(f"scope={scope}")
    material = "|".join(values)
    return f"{prefix}{hashlib.sha256(material.encode('utf-8')).hexdigest()[:24]}"


def rate_limit_scope(*, project: str | None = None, connection: str | None = None) -> str | None:
    """Non-reversible scope token for bucket keys (never the raw project hash)."""

    if not project and not connection:
        return None
    return hashlib.sha256(f"{project or ''}|{connection or ''}".encode("utf-8")).hexdigest()[:16]


class OAuthRateLimiter:
    """Fixed-window Redis limiter for OAuth start/callback/provider controls."""

    def __init__(self, *, redis=None, redis_client: Any | None = None, policy: OAuthRateLimitPolicy | None = None) -> None:
        self.redis = redis_client if redis_client is not None else redis if redis is not None else _default_redis_client()
        self.policy = policy or load_oauth_rate_limit_policy()

    def _redis_unavailable(self, bucket: str) -> OAuthRateLimitDecision:
        if self.policy.fail_closed_on_redis_error:
            raise OAuthRateLimitExceeded(bucket=bucket, retry_after=1, limit=0)
        return OAuthRateLimitDecision(allowed=True, bucket=bucket, degraded=True)

    def _ttl(self, key: str, fallback_seconds: int) -> int:
        try:
            ttl = int(self.redis.ttl(key))
        except Exception:
            return max(1, int(fallback_seconds))
        return max(1, ttl if ttl > 0 else int(fallback_seconds))

    def _consume_bucket(self, bucket: str, key: str, *, limit: int, window_seconds: int) -> OAuthRateLimitDecision:
        try:
            count = int(self.redis.incr(key))
            if count == 1 or int(self.redis.ttl(key)) < 0:
                self.redis.expire(key, max(1, int(window_seconds)))
        except Exception:
            return self._redis_unavailable(bucket)
        if count > limit:
            raise OAuthRateLimitExceeded(bucket=bucket, retry_after=self._ttl(key, window_seconds), limit=limit, key=key)
        return OAuthRateLimitDecision(allowed=True, bucket=bucket, remaining=max(0, limit - count))

    def check_start(self, *, ip_address: str, init_token_fingerprint: str | None = None, scope: str | None = None) -> OAuthRateLimitDecision:
        return self._consume_bucket(
            "start",
            _bucket_key(OAUTH_START_RATE_PREFIX, "start", _client_digest(ip_address), init_token_fingerprint, scope=scope),
            limit=self.policy.start_limit,
            window_seconds=self.policy.start_window_seconds,
        )

    def _consume_mcp_bucket(self, bucket: str, key: str, *, limit: int, window_seconds: int) -> None:
        # Create the window and charge it atomically on the shared Redis clock.
        # Never leave a permanent IP ban if a worker exits between INCR and EXPIRE.
        with self.redis.pipeline() as pipe:
            pipe.set(key, 0, ex=window_seconds, nx=True)
            pipe.incr(key)
            pipe.ttl(key)
            _, count, ttl = pipe.execute()
        if count > limit:
            raise OAuthRateLimitExceeded(bucket=bucket, limit=limit, retry_after=ttl)

    def check_mcp_failures(self, *, action: str, ip_address: str, record: bool = False,
                           limit: int | None = None, window_seconds: int | None = None) -> None:
        """Gate an exhausted network before any lookup. Only charge failed requests."""
        limit = limit or self.policy.start_limit
        window_seconds = window_seconds or self.policy.start_window_seconds
        key = _bucket_key(OAUTH_START_RATE_PREFIX, "mcp-failures", action, _client_digest(ip_address))
        if record:
            self._consume_mcp_bucket("mcp-failures", key, limit=limit, window_seconds=window_seconds)
        elif int(self.redis.get(key) or 0) >= limit:
            raise OAuthRateLimitExceeded(bucket="mcp-failures", limit=limit,
                                         retry_after=self._ttl(key, window_seconds))

    def check_mcp_grant(self, *, action: str, user_hash: str, client_id: str) -> None:
        """Share the configured token budget across one verified caller's grants.

        Client URLs and user hashes are case-sensitive. Do not normalize them or
        let an additional resource, token or grant create another budget.
        """
        key = _bucket_key(OAUTH_START_RATE_PREFIX, "mcp-grant", action,
                          hashlib.sha256(user_hash.encode()).hexdigest(), client_id)
        self._consume_mcp_bucket("mcp-grant", key, limit=self.policy.start_limit,
                                 window_seconds=self.policy.start_window_seconds)

    def check_mcp_call(self, *, budget: str, user_hash: str, client_id: str, limit: int) -> None:
        """Charge one verified caller of the built-in MCP. See src/mcp_auth/limits.py."""
        key = _bucket_key(OAUTH_START_RATE_PREFIX, "mcp-call", budget,
                          hashlib.sha256(user_hash.encode()).hexdigest(), client_id)
        self._consume_mcp_bucket("mcp-" + budget, key, limit=limit, window_seconds=60)

    def check_callback(self, *, ip_address: str, state_fingerprint: str | None = None, scope: str | None = None) -> OAuthRateLimitDecision:
        return self._consume_bucket(
            "callback",
            _bucket_key(OAUTH_CALLBACK_RATE_PREFIX, "callback", _client_digest(ip_address), state_fingerprint, scope=scope),
            limit=self.policy.callback_limit,
            window_seconds=self.policy.callback_window_seconds,
        )


    def check_state_consumption(self, *, ip_address: str, state_fingerprint: str | None = None, scope: str | None = None) -> OAuthRateLimitDecision:
        return self._consume_bucket(
            "state_consume",
            _bucket_key(OAUTH_STATE_CONSUME_RATE_PREFIX, "state_consume", _client_digest(ip_address), state_fingerprint, scope=scope),
            limit=self.policy.state_consume_limit,
            window_seconds=self.policy.state_consume_window_seconds,
        )

    check_state_consume = check_state_consumption

    def check_provider_sub_collision(self, *, provider_sub_fingerprint: str, ip_address: str | None = None, scope: str | None = None) -> OAuthRateLimitDecision:
        return self._consume_bucket(
            "sub_collision",
            _bucket_key(OAUTH_SUB_COLLISION_RATE_PREFIX, "sub_collision", provider_sub_fingerprint, _client_digest(ip_address), scope=scope),
            limit=self.policy.sub_collision_limit,
            window_seconds=self.policy.sub_collision_window_seconds,
        )

    def check_unlink_attempt(self, *, user_id: str, ip_address: str | None = None, scope: str | None = None) -> OAuthRateLimitDecision:
        return self._consume_bucket(
            "unlink",
            _bucket_key(OAUTH_UNLINK_RATE_PREFIX, "unlink", _digest(user_id), _client_digest(ip_address), scope=scope),
            limit=self.policy.unlink_limit,
            window_seconds=self.policy.unlink_window_seconds,
        )

    check_unlink = check_unlink_attempt


__all__ = [
    "rate_limit_scope",
    "OAuthRateLimitDecision",
    "OAuthRateLimitExceeded",
    "OAuthRateLimitPolicy",
    "OAuthRateLimiter",
    "load_oauth_rate_limit_policy",
]
