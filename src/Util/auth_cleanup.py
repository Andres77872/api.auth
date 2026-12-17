"""Secondary Redis cleanup. The user generation in MySQL is authoritative."""

from __future__ import annotations

import logging

from src.Util import auth_lifecycle as lifecycle
from src.Util.auth_constants import (
    REFRESH_FAMILY_PREFIX,
    SESSION_PREFIX,
    USER_REFRESH_FAMILIES_PREFIX,
    USER_SESSIONS_PREFIX,
)
from src.Util.db_config import get_connection

logger = logging.getLogger(__name__)
# Bound the amount of deferred work per poll and avoid hammering an unavailable Redis.
CLEANUP_BATCH_SIZE = 16
MAX_CLEANUP_ATTEMPTS = 8


def _sweep_user(user_id: str, generation: int, preserved: bytes | None, reason: str):
    summary = lifecycle.RevocationSummary()
    redis = lifecycle.redis_client
    for index, prefix in (
        (USER_SESSIONS_PREFIX, SESSION_PREFIX),
        (USER_REFRESH_FAMILIES_PREFIX, REFRESH_FAMILY_PREFIX),
    ):
        key = f"{index}{user_id}"
        for identifier in lifecycle._decode_set_members(redis.smembers(key)):
            entry = lifecycle._get_json(f"{prefix}{identifier}")
            if not entry or str(entry.get("user_id")) != user_id:
                redis.srem(key, identifier)
                continue
            issued = entry.get("auth_generation")
            if type(issued) is int and issued >= generation:
                continue  # The job may have been delayed across a later login.
            if (preserved and type(issued) is int and issued > 0
                    and entry.get("session_id") and entry.get("family_id")
                    and lifecycle.session_binding(user_id, entry) == preserved):
                if index == USER_SESSIONS_PREFIX:
                    summary.sessions_preserved += 1
                continue
            if index == USER_SESSIONS_PREFIX:
                lifecycle.revoke_access_session(identifier)
                summary.sessions_revoked += 1
            else:
                lifecycle.revoke_refresh_family(identifier, reason=reason)
                summary.families_revoked += 1
            redis.srem(key, identifier)
    return summary


def cleanup_committed_auth(user_id: str, *, reason: str):
    """Retry safely even if a response was lost. Never undo a committed change."""
    try:
        with get_connection() as con, con.cursor() as cur:
            cur.execute(
                "SELECT auth_generation, preserved_session, auth_cleanup_attempts, "
                "TIMESTAMPDIFF(SECOND,auth_cleanup_after,UTC_TIMESTAMP()) FROM users "
                "WHERE id=%s AND auth_cleanup_after <= UTC_TIMESTAMP() AND auth_cleanup_attempts < %s",
                (user_id, MAX_CLEANUP_ATTEMPTS),
            )
            job = cur.fetchone()
        if not job:
            return lifecycle.RevocationSummary()
        generation, preserved, attempts, lag = job
        try:
            summary = _sweep_user(user_id, generation, preserved, reason)
        except Exception:
            summary = None
            logger.warning("Session cleanup deferred, attempt=%s delay_seconds=%s", attempts + 1, lag)
        with get_connection() as con, con.cursor() as cur:
            # Another change or another successful sweep wins over a late retry.
            cur.execute(
                "UPDATE users SET auth_cleanup_after=IF(%s, NULL, "
                "DATE_ADD(UTC_TIMESTAMP(), INTERVAL %s SECOND)), auth_cleanup_attempts=%s "
                "WHERE id=%s AND auth_generation=%s AND auth_cleanup_attempts=%s "
                "AND auth_cleanup_after IS NOT NULL",
                (summary is not None, 15 * 2**attempts, 0 if summary else attempts + 1,
                 user_id, generation, attempts),
            )
        return summary
    except Exception:
        logger.warning("Committed session cleanup pending")
        return None


def retry_auth_cleanup() -> None:
    """Deferred cleanup uses the same worker clock as the outbox."""
    try:
        with get_connection() as con, con.cursor() as cur:
            cur.execute(
                "SELECT id FROM users WHERE auth_cleanup_after <= UTC_TIMESTAMP() "
                "AND auth_cleanup_attempts < %s ORDER BY auth_cleanup_after LIMIT %s",
                (MAX_CLEANUP_ATTEMPTS, CLEANUP_BATCH_SIZE),
            )
            user_ids = [row[0] for row in cur.fetchall()]
        for user_id in user_ids:
            cleanup_committed_auth(user_id, reason="generation_advanced")
    except Exception:
        logger.warning("Deferred session cleanup unavailable")
