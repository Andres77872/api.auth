"""Shared, fail-closed rate budget for the single creator credential family."""

from __future__ import annotations

import hashlib
import math
import os
import secrets
from typing import Any

from src.Util.auth_constants import PATREON_RATE_LIMIT_DEFAULTS
from src.Util.patreon.rate_limit import _configured_bucket, _default_redis_client

# Redis TIME and a single script make all workers and API replicas agree on the
# sliding client, token and 4xx windows. No denial consumes another budget.
_RESERVE = """
local t = redis.call('TIME')
local now = tonumber(t[1])*1000 + math.floor(tonumber(t[2])/1000)
local wait = math.max(0,redis.call('PTTL',KEYS[4]),redis.call('PTTL',KEYS[5]))
for i=1,3 do
    local lim = tonumber(ARGV[2*i-1])
    local period = tonumber(ARGV[2*i])
    redis.call('ZREMRANGEBYSCORE',KEYS[i],'-inf',now-period)
    if redis.call('ZCARD',KEYS[i]) >= lim then
        local first = redis.call('ZRANGE',KEYS[i],0,0,'WITHSCORES')
        wait = math.max(wait,tonumber(first[2])+period-now)
    end
end
if wait>0 then return wait end
for i=1,2 do
    redis.call('ZADD',KEYS[i],now,ARGV[7])
    redis.call('PEXPIRE',KEYS[i],ARGV[i*2])
end
return 0
"""

_FAILURE = """
local t = redis.call('TIME')
local now = tonumber(t[1])*1000 + math.floor(tonumber(t[2])/1000)
redis.call('ZADD',KEYS[1],now,ARGV[1])
redis.call('PEXPIRE',KEYS[1],ARGV[2])
local delay = tonumber(ARGV[3])
if delay>0 and redis.call('PTTL',KEYS[2]) < delay then
    redis.call('SET',KEYS[2],'1','PX',delay)
end
"""

DEFAULT_THROTTLE_SECONDS = 60  # Protect a token after a 429 with no hint.
BAD_CREDENTIAL_SECONDS = 300  # Pause rejected credentials pending rotation.
REFRESH_GAP_SECONDS = 60  # Suppress consecutive refreshes from stale replicas.


class BudgetUnavailable(RuntimeError):
    """A later retry is required before making a network request."""

    def __init__(self, seconds: int):
        self.retry_after_seconds = seconds
        super().__init__("Patreon shared provider budget unavailable")


def provider_windows(env=None) -> dict[str, tuple[int, int]]:
    """Calls allowed and seconds per window. A variable can only make them stricter."""
    windows = {}
    for name in ("api_client", "api_access_token", "api_edge_4xx"):
        limit, window = _configured_bucket(os.environ if env is None else env, name)
        ceiling, minimum = PATREON_RATE_LIMIT_DEFAULTS[name]
        windows[name] = min(limit, ceiling), max(window, minimum)
    return windows


class CreatorBudget:
    def __init__(self, family: str, *, redis: Any = None, env=None):
        self.redis = redis if redis is not None else _default_redis_client()
        # One creator per installation. A refresh never buys more quota.
        self.prefix = "patreon:provider:{" + hashlib.sha256(family.encode()).hexdigest() + "}:"
        self.windows = []
        for limit, window in provider_windows(env).values():
            self.windows.extend((limit, window * 1000))

    def reserve(self, *, refresh: bool = False) -> None:
        keys = ("client", "creator", "errors", "pause", "refresh_pause" if refresh else "rejected")
        try:
            delay = self.redis.eval(
                _RESERVE, len(keys), *(self.prefix + key for key in keys), *self.windows, secrets.token_hex(16),
            )
        except Exception:
            raise BudgetUnavailable(DEFAULT_THROTTLE_SECONDS) from None
        if delay:
            raise BudgetUnavailable(max(1, math.ceil(int(delay) / 1000)))

    def failed(self, code: int, retry: int | None, *, refresh: bool = False) -> None:
        if not 400 <= code < 500:
            return
        delay = 0
        key = "pause"
        if code == 429:
            delay = retry or DEFAULT_THROTTLE_SECONDS
        elif code in (401, 403) or refresh:
            key = "refresh_pause" if refresh else "rejected"
            delay = BAD_CREDENTIAL_SECONDS
        try:
            self.redis.eval(_FAILURE, 2, self.prefix + "errors", self.prefix + key,
                            secrets.token_hex(16), self.windows[5], delay * 1000)
        except Exception:
            raise BudgetUnavailable(DEFAULT_THROTTLE_SECONDS) from None

    def begin_refresh(self, timeout: float) -> str:
        owner = secrets.token_hex(16)
        try:
            acquired = self.redis.set(self.prefix + "rotating", owner, nx=True, ex=math.ceil(timeout) + 30)
        except Exception:
            raise BudgetUnavailable(DEFAULT_THROTTLE_SECONDS) from None
        if not acquired:
            raise BudgetUnavailable(REFRESH_GAP_SECONDS)
        return owner

    def finish_refresh(self, owner: str, *, persisted: bool, attempted: bool = True) -> None:
        try:
            self.redis.eval("""
                if redis.call('GET',KEYS[1]) == ARGV[1] then
                    if ARGV[2]=='1' then redis.call('DEL',KEYS[2]) end
                    if ARGV[4]=='1' and redis.call('TTL',KEYS[3]) < tonumber(ARGV[3]) then
                        redis.call('SET',KEYS[3],'1','EX',ARGV[3])
                    end
                    redis.call('DEL',KEYS[1])
                end
            """, 3, self.prefix + "rotating", self.prefix + "rejected", self.prefix + "refresh_pause",
                owner, int(persisted), REFRESH_GAP_SECONDS, int(attempted))
        except Exception:
            # The lock expires by itself. Never repeat a committed token rotation.
            return
