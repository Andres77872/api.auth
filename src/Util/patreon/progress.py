"""Operational counters independent of the short-lived process heartbeat."""

import hashlib
import logging
from datetime import datetime, timezone

from src.Util.patreon.catalog import configured_campaign_ids

logger = logging.getLogger(__name__)
COUNTERS = ("resolution_failures", "publication_failures", "late_discards", "incomplete_reads", "lost_claims")
# Retain the last useful sweep across worker restarts, even after heartbeat expiry.
PROGRESS_SECONDS = 7 * 86400


def scope(config):
    campaigns = tuple(sorted(configured_campaign_ids(config)))
    # A coverage signal predating a changed map must not certify the new
    # configuration. Reordering equivalent entries does not change the key.
    tiers = sorted(
        tuple(str(getattr(row, name, "")) for name in
              ("campaign_id", "tier_id", "tier_code", "plan_code", "tier_name", "active", "priority"))
        for row in getattr(config, "campaign_tier_maps", ()) or ()
    )
    identity = str(getattr(config, "client_id", None) or getattr(config, "provider_sub_pepper", "") or "")
    return "patreon:reconcile:" + hashlib.sha256(repr((identity, campaigns, tiers)).encode()).hexdigest()


def record(redis, config, *, completed=False, pages=0, members=0, duration_ms=0, counters=None, full=True):
    """Write only bounded counters and timestamps. A partial read cannot reset freshness."""
    try:
        key = scope(config)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        fields = {"last_attempt_at": now, "last_pages": pages, "last_members": members,
                  "last_duration_ms": duration_ms}
        if completed:
            fields.update(last_complete_at=now, complete_campaigns=len(configured_campaign_ids(config)),
                          complete_duration_ms=duration_ms, complete_pages=pages)
        pipe = redis.pipeline()
        if full:
            pipe.hset(key, mapping=fields)
            pipe.expire(key, PROGRESS_SECONDS)
        daily = key + ":" + now[:10]
        for name in COUNTERS:
            value = (counters or {}).get(name, 0)
            if value:
                pipe.hincrby(daily, name, value)
                pipe.expire(daily, 2 * 86400)
        pipe.execute()
    except Exception:
        logger.warning("Patreon reconciliation metrics unavailable")


def read(redis, config):
    key = scope(config)
    now = datetime.now(timezone.utc)

    def fields(name):
        return {k.decode() if isinstance(k, bytes) else k: v.decode() if isinstance(v, bytes) else v
                for k, v in redis.hgetall(name).items()}

    stats = fields(key)
    daily = fields(key + ":" + now.date().isoformat())
    last = stats.get("last_complete_at")
    age = max(0, int((now - datetime.fromisoformat(last)).total_seconds())) if last else None
    threshold = config.sync_interval_seconds + config.sync_jitter_seconds + int(stats.get("complete_duration_ms", 0)) // 1000
    status = "disabled" if not config.sync_enabled or config.sync_interval_seconds <= 0 else (
        "unknown" if age is None else ("stale" if age > threshold else "healthy")
    )
    return {
        "status": status, "last_complete_at": last, "last_complete_age_seconds": age,
        "last_attempt_at": stats.get("last_attempt_at"), "configured_campaigns": len(configured_campaign_ids(config)),
        "expected_sweep_seconds": threshold,
        **{key: int(stats[key]) if key in stats else None for key in
           ("last_pages", "last_members", "last_duration_ms", "complete_duration_ms", "complete_campaigns", "complete_pages")},
        "today_utc": {name: int(daily.get(name, 0)) for name in COUNTERS},
    }
