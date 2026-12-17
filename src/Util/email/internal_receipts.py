"""Internal enqueue receipts. The outbox provider has its own unrelated key."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import re
from typing import Any


# The timestamp belongs to the opaque key, so an old operation cannot restart
# after its replay record is purged. MySQL evaluates both admission boundaries.
FIRST_USE_SECONDS = 24 * 60 * 60
CLOCK_SKEW_SECONDS = 5 * 60
RECEIPT_DAYS = 30
_KEY = re.compile(r"v1\.([1-9][0-9]{9})\.[0-9a-f]{32}")


class ReceiptFailure(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


@dataclass(frozen=True, repr=False)
class InternalOperation:
    operation_hash: bytes
    actor_hash: bytes
    issued_at: int
    intent_hash: bytes | None = None
    previous_intent_hash: bytes | None = None

    @classmethod
    def from_header(cls, keys: list[str] | None, actor_id: str) -> "InternalOperation":
        match = _KEY.fullmatch(keys[0]) if keys and len(keys) == 1 else None
        if not match:
            raise ReceiptFailure(400, "EMAIL_OPERATION_KEY_INVALID")
        if not isinstance(actor_id, str) or not actor_id:
            raise ReceiptFailure(403, "EMAIL_OPERATION_FORBIDDEN")
        # A stable index on a random 128-bit identifier prevents a second
        # admission even across a pepper or provider change. The content
        # fingerprint is separately authenticated by EMAIL_IDEMPOTENCY_PEPPER.
        return cls(
            hashlib.sha256(b"email.send-template.v1\0" + match[0].encode()).digest(),
            hashlib.sha256(b"email.actor.v1\0" + actor_id.encode()).digest(),
            int(match[1]),
        )

    def verify(self, row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("actor_hash") is not None:
            if not hmac.compare_digest(self.actor_hash, row["actor_hash"]):
                if self.intent_hash is None:
                    raise ReceiptFailure(404, "EMAIL_RECEIPT_NOT_FOUND")
                raise ReceiptFailure(409, "EMAIL_OPERATION_CONFLICT")
            if self.intent_hash is not None and not any(
                candidate and hmac.compare_digest(candidate, row["intent_hash"])
                for candidate in (self.intent_hash, self.previous_intent_hash)
            ):
                raise ReceiptFailure(409, "EMAIL_OPERATION_CONFLICT")
            if row.get("expired"):
                raise ReceiptFailure(410, "EMAIL_RECEIPT_EXPIRED")
            if row.get("email_message_id"):
                return {
                    "email_message_id": row["email_message_id"], "template_code": row["template_code"],
                    "lifecycle_status": "template_email_enqueued", "accepted": True,
                }
        age = int(row["server_time"]) - self.issued_at
        if age < -CLOCK_SKEW_SECONDS:
            raise ReceiptFailure(400, "EMAIL_OPERATION_KEY_INVALID")
        if age >= FIRST_USE_SECONDS:
            raise ReceiptFailure(410, "EMAIL_RECEIPT_EXPIRED")
        return None
