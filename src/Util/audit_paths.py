"""Permit exact scoped lookups without storing path parameters in audit records."""

import hmac
import os


def audit_path_digest(path: str | None) -> bytes | None:
    if not path:
        return None
    # Domain separation from API keys. Query strings must never enter the digest.
    path_only = path.partition("?")[0]
    return hmac.digest(
        os.environ["API_KEY_PEPPER"].encode("utf-8"),
        b"audit-path:v1\0" + path_only.encode("utf-8"),
        "sha256",
    )
