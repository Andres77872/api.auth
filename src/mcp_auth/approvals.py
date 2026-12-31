"""Short-lived human approvals for the built-in MCP. Never persist a credential argument.

The stored preview is what the reviewer approves. It hides credential fields and
shows every other argument exactly as it will be executed.
"""

import hashlib
import hmac
import json
import secrets
import time

from redis.exceptions import WatchError

from src.assistant.tools import MAX_ARGUMENT_BYTES, redact
from src.Util.JWT_Security import JWT_SECRET_KEY

APPROVAL_TTL = 300
# Open requests of one user from one client application. Protects the reviewer's list:
# one client cannot fill it for the others.
MAX_PENDING = 50


class ApprovalQueue:
    def __init__(self, issuer, user_hash):
        self.redis = issuer.redis
        self.index = issuer.key("approvals", user_hash)

    def client_index(self, client_id):
        return self.index + ":client:" + hashlib.sha256(client_id.encode()).hexdigest()

    def fingerprint(self, identity, name, arguments, revision, tool_revision):
        payload = json.dumps(
            [
                self.index,
                identity["grant_id"],
                identity["client_id"],
                identity["project_hash"],
                name,
                arguments,
                revision,
                tool_revision,
            ],
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        # A plain digest of a request can expose low-entropy secret arguments.
        return hmac.new(
            JWT_SECRET_KEY.encode(), b"mcp:approve:v1\0" + payload.encode(), hashlib.sha256
        ).hexdigest()

    def check(self, identity, name, arguments, revision, tool_revision, *, before_use=None):
        """An identical retry consumes an approved action at most once across workers.

        `before_use` runs once, right before an approval is consumed. If it raises, the
        approval stays valid for a later retry.
        """
        fingerprint = self.fingerprint(identity, name, arguments, revision, tool_revision)
        key = self.index + ":" + fingerprint
        client_index = self.client_index(identity["client_id"])
        for _ in range(3):
            with self.redis.pipeline() as pipe:
                try:
                    pipe.watch(key)
                    raw = pipe.get(key)
                    now = int(time.time())
                    if raw:
                        item = json.loads(raw)
                        if item["expires_at"] <= now:
                            return "expired"
                        if item["status"] != "approved":
                            return item["status"]
                        if before_use:
                            before_use()
                            before_use = None  # A WATCH retry is still the same request.
                        pipe.multi()
                        pipe.delete(key)
                        pipe.zrem(self.index, fingerprint)
                        pipe.execute()
                        return "approved"
                    pipe.watch(client_index)
                    if pipe.zcount(client_index, now + 1, "+inf") >= MAX_PENDING:
                        return "limit_reached"
                    record = {
                        "id": fingerprint + "." + secrets.token_urlsafe(18),
                        "client_id": identity["client_id"],
                        "project_hash": identity["project_hash"],
                        "tool_name": name,
                        # The caller already limits the complete input to 64 KB. Do not
                        # silently drop target IDs or the end of a long text in review.
                        "arguments": redact(arguments, max_items=MAX_ARGUMENT_BYTES, require_complete=True),
                        "expires_at": now + APPROVAL_TTL,
                        "status": "pending",
                    }
                    pipe.multi()
                    pipe.set(key, json.dumps(record), ex=APPROVAL_TTL)
                    for index in (self.index, client_index):
                        pipe.zremrangebyscore(index, "-inf", now)
                        pipe.zadd(index, {fingerprint: record["expires_at"]})
                        pipe.expire(index, APPROVAL_TTL + 1)
                    pipe.execute()
                    return "pending"
                except WatchError:
                    continue
        return "conflict"

    def pending(self):
        now = int(time.time())
        values = self.redis.zrangebyscore(self.index, now + 1, "+inf")
        keys = [self.index + ":" + (name.decode() if isinstance(name, bytes) else name) for name in values]
        records = self.redis.mget(keys) if keys else []
        return [
            record for raw in records if raw for record in [json.loads(raw)] if record["status"] == "pending"
        ]

    def decide(self, approval_id, approve):
        fingerprint = approval_id.partition(".")[0]
        key = self.index + ":" + fingerprint
        with self.redis.pipeline() as pipe:
            try:
                pipe.watch(key)
                raw = pipe.get(key)
                if not raw:
                    return False
                item = json.loads(raw)
                if (
                    item["status"] != "pending"
                    or item["id"] != approval_id
                    or item["expires_at"] <= time.time()
                ):
                    return False
                item["status"] = "approved" if approve else "rejected"
                pipe.multi()
                pipe.set(key, json.dumps(item), keepttl=True)
                pipe.zrem(self.index, fingerprint)
                pipe.zrem(self.client_index(item["client_id"]), fingerprint)
                pipe.execute()
                return True
            except WatchError:
                return False
