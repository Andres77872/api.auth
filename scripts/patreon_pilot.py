"""Check the real creator feed or verify a fresh S2S read for a controlled account.

Run from the repository root with python -m scripts.patreon_pilot. Neither
mode sends an email, issues a session or changes a Patreon subscription.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import aiohttp

from src.Util.Models import (
    PATREON_RESYNC_ACCEPTED_RESPONSE_FIELD_NAMES,
    PATREON_S2S_RESPONSE_FIELD_NAMES,
    PATREON_SAFE_ENTITLEMENT_FIELD_NAMES,
)
from src.Util.patreon import sync
from src.Util.patreon.client import PatreonClient
from src.Util.patreon.config import load_patreon_config, validate_patreon_readiness

REQUIRED_LIVE_ENV = (
    "PATREON_LIVE_API_BASE_URL", "PATREON_LIVE_TEST_USER_HASH",
    "PATREON_S2S_BEARER_TOKEN", "PATREON_EXPECTED_TIER_CODE",
)


class PilotError(RuntimeError):
    """Safe to display. Never include provider text, addresses or credentials."""


async def check_provider(config):
    """Report aggregate coverage only. Never persist returned identities."""
    if (not validate_patreon_readiness(config).ready or not config.sync_enabled
            or config.api_base_url != "https://www.patreon.com/api/oauth2/v2"):
        raise PilotError("Expected a configured creator feed at the official Patreon endpoint")
    stats = dict(campaigns=0, pages=0, members=0, active=0, free=0, former=0, pending=0, map_misses=0)
    deadline = time.monotonic() + config.api_scan_seconds
    async with PatreonClient.from_config(config) as client:
        for campaign in config.campaign_ids:
            async for page in sync.iter_campaign_member_pages(client, campaign, deadline=deadline):
                stats["pages"] += 1
                for member in page["data"]:
                    decision = sync.classify_member_payload({"data": [member]}, config=config)
                    stats["members"] += 1
                    stats[decision.status] += 1
                    stats["map_misses"] += int(decision.tier_map_miss)
            stats["campaigns"] += 1
    if not stats["campaigns"]:
        raise PilotError("No campaigns checked")
    return stats


def _timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError, TypeError):
        raise PilotError("Invalid or missing observation time") from None
    if not parsed.tzinfo:
        # v1 can serialize MySQL DATETIME values without an offset. Those
        # fields are UTC, independent of the operator's local timezone.
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


async def verify_resync(request, *, user_hash, expected_tier, timeout=180, interval=3):
    """An accepted request alone is insufficient. Wait for a new valid observation."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,255}", user_hash) or not expected_tier.strip():
        raise PilotError("Invalid test user or expected tier")
    path = f"/internal/users/{user_hash}/entitlements"

    async def read():
        data = await request("GET", path)
        item = data.get("entitlement")
        if (set(data) - PATREON_S2S_RESPONSE_FIELD_NAMES or data.get("user_hash") != user_hash
                or data.get("success") is not True or not isinstance(item, dict)
                or set(item) - PATREON_SAFE_ENTITLEMENT_FIELD_NAMES or item.get("link_status") != "linked"):
            raise PilotError("Expected an existing test link with a valid S2S projection")
        return item

    before = await read()
    previous = _timestamp(before["last_synced_at"]) if before.get("last_synced_at") else None
    requested = datetime.now(timezone.utc).replace(microsecond=0)
    ack = await request("POST", path + "/patreon/resync")
    if (set(ack) - PATREON_RESYNC_ACCEPTED_RESPONSE_FIELD_NAMES
            or ack.get("success") is not True or ack.get("accepted") is not True or ack.get("status") != "queued"
            or ack.get("user_hash") != user_hash or not ack.get("correlation_id")):
        raise PilotError("A durable resync was not accepted")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        item = await read()
        observed = _timestamp(item["last_synced_at"]) if item.get("last_synced_at") else None
        if observed and observed >= requested and (not previous or observed > previous):
            now = datetime.now(timezone.utc)
            if (item.get("status") != "active" or item.get("tier_code") != expected_tier
                    or not observed <= now < _timestamp(item.get("stale_after"))):
                raise PilotError("A newer observation failed the expected tier or freshness check")
            return {"fresh_active_tier": True, "last_synced_at": observed.isoformat()}
        await asyncio.sleep(min(interval, max(0, deadline - time.monotonic())))
    raise PilotError("No newer observation within the pilot window")


async def live_resync(env):
    if env.get("RUN_PATREON_E2E", "").strip().lower() not in {"true", "1", "yes", "on"}:
        raise PilotError("Live resync requires explicit opt-in")
    if not all(env.get(key, "").strip() for key in REQUIRED_LIVE_ENV):
        raise PilotError("Missing pilot settings")
    base = env["PATREON_LIVE_API_BASE_URL"].rstrip("/")
    url = urlsplit(base)
    local = url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}
    if (not url.hostname or (url.scheme != "https" and not local) or url.path or url.query
            or url.fragment or url.username is not None or url.password is not None):
        raise PilotError("Use the trusted HTTPS authentication origin or local loopback")
    token = env["PATREON_S2S_BEARER_TOKEN"]
    async with aiohttp.ClientSession(
        headers={"Authorization": "Bearer " + token}, cookie_jar=aiohttp.DummyCookieJar(),
        timeout=aiohttp.ClientTimeout(total=10), trust_env=False,
    ) as session:
        async def request(method, path):
            async with session.request(method, base + path, allow_redirects=False) as response:
                if response.status != (202 if method == "POST" else 200) or response.cookies:
                    raise PilotError("Unexpected HTTP status or cookie in S2S response")
                data = await response.json()
                if not isinstance(data, dict) or token in json.dumps(data):
                    raise PilotError("Unsafe response from the pilot")
                return data

        return await verify_resync(request, user_hash=env["PATREON_LIVE_TEST_USER_HASH"],
                                   expected_tier=env["PATREON_EXPECTED_TIER_CODE"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--provider", action="store_true", help="Read-only campaign and classification counts")
    mode.add_argument("--resync", action="store_true", help="Request a new observation of a linked test user")
    args = parser.parse_args()
    try:
        result = asyncio.run(check_provider(load_patreon_config()) if args.provider else live_resync(os.environ))
    except PilotError as exc:
        raise SystemExit(str(exc)) from None
    except Exception as exc:
        raise SystemExit(f"Pilot failed ({type(exc).__name__})") from None
    print(json.dumps(result, sort_keys=True))
    if result.get("map_misses"):
        raise SystemExit("Unmapped tiers found in the creator feed")


if __name__ == "__main__":
    main()
