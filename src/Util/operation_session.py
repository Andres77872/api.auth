"""Propagate a verified root identity for exactly one in-process application call.

The handle is local to the current async context. It is never a session in
Redis or a signed access token. External HTTP callers cannot create a binding.
"""

import secrets
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

from src.Util.Models import EnhancedUserLogin


@dataclass
class OperationSession:
    login: EnhancedUserLogin = field(repr=False)
    claims: dict = field(repr=False)
    expires_at: int
    active: bool = True


_current: ContextVar[OperationSession | None] = ContextVar("application_operation", default=None)


def current_operation(token: str) -> OperationSession | None:
    session = _current.get()
    if (
        session
        and session.active
        and time.time() < session.expires_at
        and token == session.login.access_token
    ):
        return session
    return None


@contextmanager
def root_operation(context, identity):
    """The caller has already checked the audience, grant and the exact tool policy."""
    if (
        context.user.user_type != "root"
        or identity["sub"] != context.user.user_hash
        or identity["project_hash"] != context.project.project_hash
        or not identity.get("session_id")
    ):
        raise PermissionError("Missing root delegation")
    handle = "operation.local." + secrets.token_urlsafe(32)
    login = EnhancedUserLogin(
        access_token=handle,
        user_id=str(context.user.id),
        user_hash=identity["sub"],
        user_type="root",
        username=context.user.username,
        scope="project",
        project_id=str(context.project.id),
        project_hash=context.project.project_hash,
        project_name=context.project.project_name,
        permissions=context.permissions,
        groups=context.groups,
        session_length=0,
    )
    # Carry the original sign-in time. Opening a tool never refreshes a reauth proof.
    claims = {field: identity.get(field) for field in (
        "auth_time", "session_id", "family_id", "auth_generation",
    )}
    binding = OperationSession(login, claims, min(identity["exp"], int(time.time()) + 60))
    marker = _current.set(binding)
    try:
        yield handle
    finally:
        # Child tasks may have inherited the context before it was reset.
        binding.active = False
        _current.reset(marker)
