"""Idempotency-Key helpers for transactional auth email flows.

Trace:
- SDD `email-activation` task 4.9.
- Spec requirement: public `Idempotency-Key` support, non-reversible key
  hashing, semantic request binding, replay/conflict handling, Redis replay
  cache support, and MySQL as local authoritative truth.
"""

from __future__ import annotations

import hmac
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from src.Util.error_handler import public_email_accepted_body


IDEMPOTENCY_HASH_VERSION = "v1"
IDEMPOTENCY_KEY_MAX_LENGTH = 128
IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class IdempotencyKeyError(ValueError):
    """Raised for structurally invalid public Idempotency-Key headers."""


@dataclass(frozen=True)
class IdempotencyRecord:
    status: str
    idempotency_id: str | None
    replay_status_code: int
    replay_body: dict[str, Any]
    email_message_id: str | None = None
    expires_at: datetime | None = None

    @property
    def is_replay(self) -> bool:
        return self.status in {"complete", "in_progress"}

    @property
    def is_conflict(self) -> bool:
        return self.status == "conflict"


def _ensure_bytes(value: str | bytes, *, name: str) -> bytes:
    if isinstance(value, bytes):
        if value:
            return value
    elif isinstance(value, str) and value.strip():
        return value.encode("utf-8")
    raise ValueError(f"{name} must not be empty")


def validate_idempotency_key(raw_key: str | None) -> str | None:
    """Validate a public Idempotency-Key header without logging it."""

    if raw_key is None:
        return None
    key = str(raw_key).strip()
    if not key:
        return None
    if len(key) > IDEMPOTENCY_KEY_MAX_LENGTH or not IDEMPOTENCY_KEY_RE.match(key):
        raise IdempotencyKeyError("invalid Idempotency-Key header")
    return key


def hash_idempotency_key(key: str, *, pepper: str | bytes) -> bytes:
    """Return the non-reversible local hash for a public idempotency key."""

    validated = validate_idempotency_key(key)
    if not validated:
        raise IdempotencyKeyError("Idempotency-Key header is required")
    material = f"{IDEMPOTENCY_HASH_VERSION}:idempotency-key:{validated}".encode("utf-8")
    return hmac.digest(_ensure_bytes(pepper, name="pepper"), material, "sha256")


def _json_default(value: Any) -> str:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    return str(value)


def _canonical_body(body: Mapping[str, Any] | None) -> str:
    return json.dumps(body or {}, sort_keys=True, separators=(",", ":"), default=_json_default)


def _hash_or_none(value: str | bytes | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


def request_fingerprint(
    *,
    scope: str,
    user_id: str | None,
    recipient_hash: str | bytes | None,
    body: Mapping[str, Any] | None,
    pepper: str | bytes,
) -> bytes:
    """Bind an idempotency key to endpoint, actor, recipient, and body."""

    canonical = {
        "scope": str(scope or "").strip(),
        "user_id": user_id or None,
        "recipient_hash": _hash_or_none(recipient_hash),
        "body": json.loads(_canonical_body(body)),
    }
    material = (
        f"{IDEMPOTENCY_HASH_VERSION}:request:"
        + json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=_json_default)
    ).encode("utf-8")
    return hmac.digest(_ensure_bytes(pepper, name="pepper"), material, "sha256")


def replay_body_or_default(body: Mapping[str, Any] | None = None) -> dict[str, Any]:
    if body is None:
        return public_email_accepted_body()
    return dict(body)


def _decode_replay_body(value: Any) -> dict[str, Any]:
    if value is None:
        return public_email_accepted_body()
    if isinstance(value, dict):
        return value
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
            return decoded if isinstance(decoded, dict) else public_email_accepted_body()
        except json.JSONDecodeError:
            return public_email_accepted_body()
    return public_email_accepted_body()


def _parse_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def record_from_db_row(row: Mapping[str, Any] | None) -> IdempotencyRecord | None:
    if not row:
        return None
    return IdempotencyRecord(
        status=str(row.get("idempotency_status") or row.get("status") or "unknown"),
        idempotency_id=row.get("idempotency_id") or row.get("id"),
        replay_status_code=int(row.get("replay_status_code") or 202),
        replay_body=_decode_replay_body(row.get("replay_body")),
        email_message_id=row.get("email_message_id"),
        expires_at=_parse_datetime(row.get("expires_at")),
    )


__all__ = [
    "IDEMPOTENCY_HASH_VERSION",
    "IDEMPOTENCY_KEY_MAX_LENGTH",
    "IdempotencyKeyError",
    "IdempotencyRecord",
    "hash_idempotency_key",
    "record_from_db_row",
    "replay_body_or_default",
    "request_fingerprint",
    "validate_idempotency_key",
]
