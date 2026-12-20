"""Auth token-pair lifecycle helpers.

This module is the single shared abstraction for the new access/refresh-token
family model. Phase 2 starts with issuance, hashing, key storage, and revocation
primitives; route-level rotation and validation consumers are wired in later
phases.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional
from unittest.mock import Mock
from uuid import uuid4

from fastapi import HTTPException
from redis.exceptions import WatchError

from src.Util.JWT_Security import JWTTokenHandler, JWT_ACCESS_TOKEN_EXPIRE_MINUTES
from src.Util.auth_constants import (
    ACCESS_COOKIE_NAME,
    ACCESS_COOKIE_PATH,
    AUTH_SCOPE_PLATFORM,
    AUTH_SCOPE_PROJECT,
    COOKIE_HTTPONLY,
    COOKIE_SAMESITE,
    COOKIE_SECURE,
    PLATFORM_COLLECTION_SENTINEL,
    REFRESH_COOKIE_NAME,
    REFRESH_COOKIE_PATH,
    REFRESH_ANCHOR_PREFIX,
    REFRESH_FAMILY_PREFIX,
    REFRESH_FAMILY_TTL_SECONDS,
    REFRESH_REPLAY_GRACE_SECONDS,
    REFRESH_TOKEN_PREFIX,
    REFRESH_USED_PREFIX,
    REMEMBER_ME_REFRESH_TTL_SECONDS,
    REVOKED_FAMILY_PREFIX,
    SESSION_FULL_PREFIX,
    SESSION_PREFIX,
    TOKEN_TYPE_BEARER,
    USER_AUTH_REVOKED_PREFIX,
    USER_AUTH_REVOKED_TTL_SECONDS,
    USER_REFRESH_FAMILIES_PREFIX,
    USER_SESSIONS_PREFIX,
)
from src.Util.db_config import redis_client


logger = logging.getLogger(__name__)


def _id_prefix(value: Any) -> str:
    """Short, non-reversible handle for correlating auth events in logs."""
    return str(value or "")[:8]


@dataclass
class TokenPair:
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int
    refresh_expires_in: int
    expires_at: datetime
    refresh_expires_at: datetime
    remember_me: bool
    access_claims: Dict[str, Any]
    refresh_claims: Dict[str, Any]
    cookie_metadata: Dict[str, Dict[str, Any]] = field(default_factory=dict)


@dataclass
class RefreshRotation:
    token_pair: TokenPair
    login_data: Any
    session_payload: Dict[str, Any]
    family_payload: Dict[str, Any]
    old_access_jti: str
    old_refresh_jti: str
    auth_context: Optional["AuthContext"] = None


@dataclass
class AuthContext:
    """DB-backed active user/context reconstruction result.

    This is intentionally small: route response shaping still belongs in the
    routes/models layer. The lifecycle layer only proves that the user, scope,
    project/platform context, and authorization hooks are still valid before a
    cached full-session representation may be trusted.
    """

    scope: str
    user: Any
    project: Optional[Any] = None
    permissions: List[str] = field(default_factory=list)
    groups: List[str] = field(default_factory=list)
    available_projects: List[Any] = field(default_factory=list)
    # Raw group rows behind ``groups``. Only populated where real group records
    # were loaded from the DB, so callers can emit true group hashes instead of
    # echoing names into hash fields. Stays empty for the synthetic root/admin
    # group labels, which have no corresponding row.
    group_records: List[Any] = field(default_factory=list)


@dataclass
class RevocationSummary:
    sessions_seen: int = 0
    sessions_revoked: int = 0
    families_revoked: int = 0
    sessions_preserved: int = 0
    sessions_skipped: int = 0
    sessions_missing: int = 0


class OAuthSessionAuthorizationDenied(RuntimeError):
    """Internal, redacted reason for refusing a session-bound OAuth transaction."""

    def __init__(self, reason: str, *, project_access_denied: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.project_access_denied = project_access_denied


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def compute_refresh_expires_at(
    now: Optional[datetime] = None,
    ttl_seconds: int = REFRESH_FAMILY_TTL_SECONDS,
) -> datetime:
    base = now or _utc_now()
    return base + timedelta(seconds=ttl_seconds)


def _parse_datetime(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _seconds_until(value: Any, now: Optional[datetime] = None) -> int:
    expires_at = _parse_datetime(value)
    if expires_at is None:
        return 0
    current = now or _utc_now()
    return max(0, int((expires_at - current).total_seconds()))


def _cache_ttl_for_family(family: Optional[Dict[str, Any]]) -> int:
    if not family:
        return REFRESH_FAMILY_TTL_SECONDS
    if family.get("remember_me"):
        return max(1, _seconds_until(family.get("absolute_expires_at") or family.get("expires_at")))
    return int(family.get("refresh_ttl_seconds") or REFRESH_FAMILY_TTL_SECONDS)


def hash_refresh_token(refresh_token: str) -> str:
    return hashlib.sha256(refresh_token.encode()).hexdigest()


def _json_default(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _set_json(key: str, value: Dict[str, Any], ttl_seconds: int) -> None:
    redis_client.set(key, json.dumps(value, default=_json_default), ex=ttl_seconds)


def _get_json(key: str) -> Optional[Dict[str, Any]]:
    raw = redis_client.get(key)
    if not raw:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode()
    return json.loads(raw)


def _loads_json(raw: Any) -> Optional[Dict[str, Any]]:
    if not raw:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode()
    return json.loads(raw)


def _refresh_anchor_key(family_id: str) -> str:
    return f"{REFRESH_ANCHOR_PREFIX}{family_id}"


def _decode_set_members(members: Iterable[Any]) -> List[str]:
    decoded = []
    for member in members:
        if isinstance(member, bytes):
            member = member.decode()
        decoded.append(str(member))
    return decoded


def _build_refresh_anchor_payload(
    *,
    session_payload: Dict[str, Any],
    family_payload: Dict[str, Any],
) -> Dict[str, Any]:
    """Build the long-lived, non-secret refresh continuity seed.

    The anchor deliberately excludes raw tokens, token hashes, permissions,
    groups, and full-session cache payloads. Rotation still reconstructs the
    authoritative user/project/permission context through DB hooks before a new
    pair is issued.
    """
    scope = str(session_payload.get("scope") or family_payload.get("scope") or AUTH_SCOPE_PROJECT)
    project_hash = session_payload.get("project_hash") if scope == AUTH_SCOPE_PROJECT else None
    collection = session_payload.get("collection")
    if scope == AUTH_SCOPE_PLATFORM:
        collection = PLATFORM_COLLECTION_SENTINEL
    else:
        collection = collection or project_hash or family_payload.get("project_hash")

    created_at = family_payload.get("created_at") or session_payload.get("issued_at")
    updated_at = family_payload.get("updated_at") or created_at

    return {
        "anchor_version": 2,
        "auth_generation": family_payload["auth_generation"],
        "family_id": family_payload.get("family_id") or session_payload.get("family_id"),
        "session_id": session_payload.get("session_id"),
        "status": "active",
        "user_id": session_payload.get("user_id") or family_payload.get("user_id"),
        "user_hash": session_payload.get("user_hash") or family_payload.get("user_hash"),
        "username": session_payload.get("username"),
        "user_type": session_payload.get("user_type"),
        "scope": scope,
        "collection": collection,
        "project_id": session_payload.get("project_id") if scope == AUTH_SCOPE_PROJECT else None,
        "project_hash": project_hash,
        "project_name": session_payload.get("project_name") if scope == AUTH_SCOPE_PROJECT else None,
        "current_access_jti": family_payload.get("current_access_jti") or session_payload.get("access_jti"),
        "current_refresh_jti": family_payload.get("current_refresh_jti") or session_payload.get("refresh_jti"),
        "created_at": created_at,
        "updated_at": updated_at,
        "expires_at": family_payload.get("expires_at"),
        "remember_me": bool(family_payload.get("remember_me") or session_payload.get("remember_me", False)),
        "refresh_ttl_seconds": family_payload.get("refresh_ttl_seconds") or session_payload.get("refresh_ttl_seconds"),
        "absolute_expires_at": family_payload.get("absolute_expires_at") or session_payload.get("absolute_expires_at"),
    }


def _anchor_matches_claims_and_family(
    anchor: Optional[Dict[str, Any]],
    claims: Dict[str, Any],
    family: Dict[str, Any],
) -> bool:
    if not anchor or anchor.get("anchor_version") != 2 or anchor.get("status") != "active":
        return False

    family_id = str(family.get("family_id") or "")
    refresh_jti = str(claims.get("jti") or "")
    scope = str(family.get("scope") or claims.get("scope") or AUTH_SCOPE_PROJECT)
    expected_collection = (
        PLATFORM_COLLECTION_SENTINEL
        if scope == AUTH_SCOPE_PLATFORM
        else (family.get("project_hash") or anchor.get("project_hash"))
    )

    required_comparisons = {
        "auth_generation": family.get("auth_generation"),
        "family_id": family_id,
        "session_id": claims.get("session_id"),
        "user_hash": family.get("user_hash") or claims.get("user_hash"),
        "scope": scope,
        "current_refresh_jti": refresh_jti,
    }
    for anchor_field, expected in required_comparisons.items():
        if expected is None or str(anchor.get(anchor_field)) != str(expected):
            return False

    if family.get("current_access_jti") and str(anchor.get("current_access_jti")) != str(family.get("current_access_jti")):
        return False
    if expected_collection is None or str(anchor.get("collection")) != str(expected_collection):
        return False
    if str(claims.get("collection")) != str(expected_collection):
        return False
    return True


def _anchor_to_session_seed(
    anchor: Dict[str, Any],
    claims: Dict[str, Any],
    family: Dict[str, Any],
) -> Dict[str, Any]:
    scope = str(anchor.get("scope") or family.get("scope") or claims.get("scope") or AUTH_SCOPE_PROJECT)
    collection = PLATFORM_COLLECTION_SENTINEL if scope == AUTH_SCOPE_PLATFORM else anchor.get("collection")
    project_hash = anchor.get("project_hash") if scope == AUTH_SCOPE_PROJECT else None
    if scope == AUTH_SCOPE_PROJECT and not collection:
        collection = project_hash

    return {
        "auth_generation": anchor.get("auth_generation"),
        "access_jti": anchor.get("current_access_jti") or family.get("current_access_jti"),
        "session_id": anchor.get("session_id") or claims.get("session_id"),
        "family_id": anchor.get("family_id") or family.get("family_id"),
        "refresh_jti": anchor.get("current_refresh_jti") or claims.get("jti"),
        "user_id": anchor.get("user_id") or family.get("user_id"),
        "user_hash": anchor.get("user_hash") or family.get("user_hash") or claims.get("user_hash"),
        "username": anchor.get("username"),
        "user_type": anchor.get("user_type"),
        "scope": scope,
        "collection": collection,
        "project_id": anchor.get("project_id") if scope == AUTH_SCOPE_PROJECT else None,
        "project_hash": project_hash,
        "project_name": anchor.get("project_name") if scope == AUTH_SCOPE_PROJECT else None,
        "issued_at": anchor.get("updated_at") or anchor.get("created_at"),
        "expires_at": None,
        "remember_me": bool(anchor.get("remember_me", False)),
        "refresh_ttl_seconds": anchor.get("refresh_ttl_seconds"),
        "absolute_expires_at": anchor.get("absolute_expires_at"),
    }


def _as_mapping(value: Any) -> Dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    if hasattr(type(value), "model_dump"):
        return value.model_dump()
    return {
        key: getattr(value, key)
        for key in dir(value)
        if not key.startswith("_") and not callable(getattr(value, key))
    }


def _field(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, dict):
        return value.get(name, default)
    attr = getattr(value, name, default)
    # MagicMock fabricates missing attributes on access. Treat those fabricated
    # child mocks as absent so tests and dependency fakes don't leak invalid
    # values into strict Pydantic response models.
    if isinstance(attr, Mock) and name not in getattr(value, "__dict__", {}):
        return default
    return attr


def _project_is_active_for_auth(project: Any) -> bool:
    """Auth contexts may only target active, non-archived projects."""
    if not bool(_field(project, "is_active", True)):
        return False
    return not bool(_field(project, "archived", False))


def _call_user_by_hash(get_user_by_hash_fn: Callable[..., Any], user_hash: str) -> Any:
    try:
        return get_user_by_hash_fn(user_hash, include_inactive=True)
    except TypeError:
        return get_user_by_hash_fn(user_hash)


def _default_get_user_by_hash(user_hash: str, include_inactive: bool = True) -> Any:
    from src.Util.db.db_users import get_user_by_hash

    return get_user_by_hash(user_hash, include_inactive=include_inactive)


def _default_get_project_by_hash(project_hash: str) -> Any:
    from src.Util.db.db_projects import get_project_by_hash

    return get_project_by_hash(project_hash)


def _default_check_admin_project_access(user_id: str, project_id: str) -> bool:
    # Use the DB helper directly to avoid importing db_enhanced at module load
    # time; db_enhanced will later delegate validation into this module.
    from src.Util.db.db_users import check_admin_multi_project_access

    return check_admin_multi_project_access(user_id, project_id)


def _default_get_user_groups_in_project_by_hash(user_id: str, project_hash: str) -> List[Any]:
    from src.Util.db.db_user_groups import get_user_groups_in_project_by_hash

    return get_user_groups_in_project_by_hash(user_id, project_hash)


def _default_get_user_permissions(user_id: str) -> List[str]:
    from src.Util.db.db_global_roles import get_user_permissions

    return get_user_permissions(user_id)


def _default_get_user_accessible_projects(user_id: str) -> List[Any]:
    from src.Util.db.db_user_groups import get_user_accessible_projects

    return get_user_accessible_projects(user_id)


def _group_names(groups: Iterable[Any]) -> List[str]:
    return [str(_field(group, "group_name", group)) for group in groups]


def _safe_call_list(fn: Callable[..., Iterable[Any]], *args: Any) -> List[Any]:
    try:
        return list(fn(*args) or [])
    except Exception:
        return []


def _revoke_context_state(session_payload: Dict[str, Any], reason: str) -> None:
    family_id = session_payload.get("family_id")
    access_jti = (
        session_payload.get("access_jti")
        or session_payload.get("jti")
        or session_payload.get("current_access_jti")
    )

    if family_id:
        revoke_refresh_family(str(family_id), reason=reason)
    elif access_jti:
        revoke_access_session(str(access_jti))


def load_active_user(
    user_hash: str,
    *,
    session_payload: Optional[Dict[str, Any]] = None,
    get_user_by_hash_fn: Optional[Callable[..., Any]] = None,
) -> Optional[Any]:
    """Load a user including inactive rows and fail closed if not active.

    The adapter intentionally asks for inactive visibility so missing and
    deactivated users can both be classified instead of letting a default
    active-only lookup hide the reason. In either case, known auth state is
    revoked before returning ``None``.
    """
    getter = get_user_by_hash_fn or _default_get_user_by_hash
    user = _call_user_by_hash(getter, user_hash)
    payload = session_payload or {}

    if user is None:
        _revoke_context_state(payload, reason="missing_user")
        return None

    if not bool(_field(user, "is_active", True)):
        _revoke_context_state(payload, reason="inactive_user")
        return None

    return user


def session_binding(user_id: str, claims: dict[str, Any]) -> bytes:
    """Only the same verified sign-in can survive a user-initiated change."""
    generation = claims.get("auth_generation")
    if (type(generation) is not int or generation < 1
            or not claims.get("session_id") or not claims.get("family_id")):
        raise _auth_unauthorized("Sign-in required")
    fields = (str(user_id), str(claims["session_id"]), str(claims["family_id"]), generation)
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).digest()


def _valid_generation(user: Any, session: dict[str, Any]) -> bool:
    issued = session.get("auth_generation")
    current = _field(user, "auth_generation")
    if type(issued) is not int or type(current) is not int or not 0 < issued <= current:
        return False
    # Never rehydrate privileges carried by a stale session after a role change.
    issued_role = session.get("user_type")
    current_role = _field(user, "user_type")
    if issued_role is not None and current_role is not None and issued_role != current_role:
        return False
    if issued == current:
        return True
    preserved = _field(user, "preserved_session")
    return bool(preserved and session.get("session_id") and session.get("family_id")
                and session_binding(_field(user, "id"), session) == preserved)


def reconstruct_auth_context(
    session_payload: Dict[str, Any],
    *,
    get_user_by_hash_fn: Optional[Callable[..., Any]] = None,
    get_project_by_hash_fn: Optional[Callable[[str], Any]] = None,
    check_admin_project_access_fn: Optional[Callable[[str, str], bool]] = None,
    get_user_groups_in_project_by_hash_fn: Optional[Callable[[str, str], Iterable[Any]]] = None,
    get_user_permissions_fn: Optional[Callable[[str], Iterable[str]]] = None,
    get_user_accessible_projects_fn: Optional[Callable[[str], Iterable[Any]]] = None,
) -> Optional[AuthContext]:
    """Reconstruct active project/platform auth context through DB hooks.

    This adapter is used by later validation/refresh/switch paths to ensure a
    cached session cannot bypass missing-user, inactive-user, platform-scope, or
    project-access checks.
    """
    user_hash = session_payload.get("user_hash")
    if not user_hash:
        _revoke_context_state(session_payload, reason="missing_user")
        return None

    user = load_active_user(
        str(user_hash),
        session_payload=session_payload,
        get_user_by_hash_fn=get_user_by_hash_fn,
    )
    if user is None or not _valid_generation(user, session_payload):
        return None

    scope = session_payload.get("scope") or AUTH_SCOPE_PROJECT
    user_id = str(_field(user, "id", session_payload.get("user_id")))
    if session_payload.get("user_id") is not None and str(session_payload["user_id"]) != user_id:
        return None
    user_type = str(_field(user, "user_type", session_payload.get("user_type", "consumer")))

    if scope == AUTH_SCOPE_PLATFORM:
        if user_type not in {"root", "admin"}:
            _revoke_context_state(session_payload, reason="platform_access_denied")
            return None

        if user_type == "root":
            default_permissions = ["admin", "global_admin", "manage_users", "manage_roles", "unrestricted_access"]
            default_groups = ["platform_root_users"]
        else:
            default_permissions = ["admin", "project_admin", "manage_users", "manage_roles", "manage_permissions"]
            default_groups = ["platform_admins"]

        return AuthContext(
            scope=AUTH_SCOPE_PLATFORM,
            user=user,
            project=None,
            permissions=list(session_payload.get("permissions") or default_permissions),
            groups=list(session_payload.get("groups") or default_groups),
            available_projects=[],
        )

    project_hash = session_payload.get("project_hash") or session_payload.get("collection")
    if not project_hash:
        _revoke_context_state(session_payload, reason="missing_project_context")
        return None

    project_getter = get_project_by_hash_fn or _default_get_project_by_hash
    project = project_getter(str(project_hash))
    if project is None:
        _revoke_context_state(session_payload, reason="missing_project")
        return None
    if not _project_is_active_for_auth(project):
        _revoke_context_state(session_payload, reason="project_inactive_or_archived")
        return None

    accessible_projects_getter = get_user_accessible_projects_fn or _default_get_user_accessible_projects
    available_projects = _safe_call_list(accessible_projects_getter, user_id)

    if user_type == "root":
        return AuthContext(
            scope=AUTH_SCOPE_PROJECT,
            user=user,
            project=project,
            permissions=list(session_payload.get("permissions") or ["admin", "global_admin", "unrestricted_access"]),
            groups=list(session_payload.get("groups") or ["root_users"]),
            available_projects=available_projects,
        )

    if user_type == "admin":
        access_checker = check_admin_project_access_fn or _default_check_admin_project_access
        if not access_checker(user_id, str(_field(project, "id"))):
            _revoke_context_state(session_payload, reason="project_access_denied")
            return None
        return AuthContext(
            scope=AUTH_SCOPE_PROJECT,
            user=user,
            project=project,
            permissions=list(session_payload.get("permissions") or ["admin", "project_admin", "manage_users", "manage_groups", "manage_permissions"]),
            groups=list(session_payload.get("groups") or ["project_admins"]),
            available_projects=available_projects,
        )

    groups_getter = get_user_groups_in_project_by_hash_fn or _default_get_user_groups_in_project_by_hash
    groups = _safe_call_list(groups_getter, user_id, str(project_hash))
    if not groups:
        _revoke_context_state(session_payload, reason="project_access_denied")
        return None

    permissions_getter = get_user_permissions_fn or _default_get_user_permissions
    permissions = [str(permission) for permission in _safe_call_list(permissions_getter, user_id)]

    return AuthContext(
        scope=AUTH_SCOPE_PROJECT,
        user=user,
        project=project,
        permissions=permissions,
        groups=_group_names(groups),
        available_projects=available_projects,
        group_records=list(groups),
    )


def _build_cookie_metadata(refresh_max_age: int = REFRESH_FAMILY_TTL_SECONDS) -> Dict[str, Dict[str, Any]]:
    access_ttl = int(JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60)
    return {
        "access": {
            "name": ACCESS_COOKIE_NAME,
            "path": ACCESS_COOKIE_PATH,
            "max_age": access_ttl,
            "httponly": COOKIE_HTTPONLY,
            "secure": COOKIE_SECURE,
            "samesite": COOKIE_SAMESITE,
        },
        "refresh": {
            "name": REFRESH_COOKIE_NAME,
            "path": REFRESH_COOKIE_PATH,
            "max_age": refresh_max_age,
            "httponly": COOKIE_HTTPONLY,
            "secure": COOKIE_SECURE,
            "samesite": COOKIE_SAMESITE,
        },
    }


def _issue_token_pair(
    *,
    user: Any,
    scope: str,
    collection: Optional[str],
    project: Optional[Any] = None,
    permissions: Optional[List[str]] = None,
    groups: Optional[List[str]] = None,
    group_ids: Optional[List[str]] = None,
    remember_me: bool = False,
    refresh_ttl_seconds: Optional[int] = None,
) -> TokenPair:
    user_data = _as_mapping(user)
    generation = _field(user, "auth_generation")
    if type(generation) is not int or generation < 1:
        raise _auth_unauthorized("Sign-in generation unavailable")
    project_data = _as_mapping(project)
    now = _utc_now()
    access_ttl = int(JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60)
    access_expires_at = now + timedelta(seconds=access_ttl)
    effective_refresh_ttl = int(
        refresh_ttl_seconds
        or (REMEMBER_ME_REFRESH_TTL_SECONDS if remember_me else REFRESH_FAMILY_TTL_SECONDS)
    )
    refresh_expires_at = compute_refresh_expires_at(now, effective_refresh_ttl)
    absolute_expires_at = refresh_expires_at.isoformat() if remember_me else None

    family_id = str(uuid4())
    session_id = str(uuid4())
    access_jti = str(uuid4())
    refresh_jti = str(uuid4())
    # A new token family is only issued after the user proved their credentials
    # (password, OAuth or registration), so this is the session's sign-in time.
    auth_time = int(now.timestamp())

    access_token = JWTTokenHandler.create_access_token(
        session_id=session_id,
        user_hash=user_data.get("user_hash"),
        collection=collection,
        scope=scope,
        jti=access_jti,
        family_id=family_id,
        auth_generation=generation,
        auth_time=auth_time,
    )
    refresh_token = JWTTokenHandler.create_refresh_token(
        session_id=session_id,
        user_hash=user_data.get("user_hash"),
        collection=collection,
        scope=scope,
        jti=refresh_jti,
        family_id=family_id,
        auth_generation=generation,
        expires_delta=timedelta(seconds=effective_refresh_ttl),
    )
    access_claims = JWTTokenHandler.decode_access_token(access_token)
    refresh_claims = JWTTokenHandler.decode_refresh_token(refresh_token)

    session_payload = {
        "auth_generation": generation,
        "access_jti": access_jti,
        "session_id": session_id,
        "family_id": family_id,
        "refresh_jti": refresh_jti,
        "user_id": user_data.get("id"),
        "user_hash": user_data.get("user_hash"),
        "username": user_data.get("username"),
        "user_type": user_data.get("user_type", "consumer"),
        "scope": scope,
        "project_id": project_data.get("id"),
        "project_hash": project_data.get("project_hash") if scope == AUTH_SCOPE_PROJECT else None,
        "project_name": project_data.get("project_name") if scope == AUTH_SCOPE_PROJECT else None,
        "collection": collection,
        "permissions": permissions or [],
        "groups": groups or [],
        "user_group_ids": group_ids or [],
        "user_group_names": groups or [],
        "issued_at": now.isoformat(),
        "auth_time": auth_time,
        "expires_at": access_expires_at.isoformat(),
        "remember_me": bool(remember_me),
        "refresh_ttl_seconds": effective_refresh_ttl,
        "absolute_expires_at": absolute_expires_at,
    }
    family_payload = {
        "session_id": session_id,
        "auth_generation": generation,
        "family_id": family_id,
        "status": "active",
        "user_id": user_data.get("id"),
        "user_hash": user_data.get("user_hash"),
        "scope": scope,
        "project_id": project_data.get("id") if scope == AUTH_SCOPE_PROJECT else None,
        "project_hash": project_data.get("project_hash") if scope == AUTH_SCOPE_PROJECT else None,
        "current_refresh_jti": refresh_jti,
        "current_access_jti": access_jti,
        "created_at": now.isoformat(),
        "updated_at": now.isoformat(),
        "auth_time": auth_time,
        "expires_at": refresh_expires_at.isoformat(),
        "remember_me": bool(remember_me),
        "refresh_ttl_seconds": effective_refresh_ttl,
        "absolute_expires_at": absolute_expires_at,
        "revoked_at": None,
        "revocation_reason": None,
    }
    refresh_payload = {
        "refresh_jti": refresh_jti,
        "family_id": family_id,
        "user_id": user_data.get("id"),
        "token_hash": hash_refresh_token(refresh_token),
        "status": "current",
        "parent_jti": None,
        "child_jti": None,
        "issued_at": now.isoformat(),
        "used_at": None,
        "expires_at": refresh_expires_at.isoformat(),
        "remember_me": bool(remember_me),
        "refresh_ttl_seconds": effective_refresh_ttl,
        "absolute_expires_at": absolute_expires_at,
    }
    anchor_payload = _build_refresh_anchor_payload(
        session_payload=session_payload,
        family_payload=family_payload,
    )

    _set_json(f"{SESSION_PREFIX}{access_jti}", session_payload, access_ttl)
    _set_json(f"{REFRESH_FAMILY_PREFIX}{family_id}", family_payload, effective_refresh_ttl)
    _set_json(f"{REFRESH_TOKEN_PREFIX}{refresh_jti}", refresh_payload, effective_refresh_ttl)
    _set_json(_refresh_anchor_key(family_id), anchor_payload, effective_refresh_ttl)
    redis_client.sadd(f"{USER_SESSIONS_PREFIX}{user_data.get('id')}", access_jti)
    redis_client.expire(f"{USER_SESSIONS_PREFIX}{user_data.get('id')}", effective_refresh_ttl)
    redis_client.sadd(f"{USER_REFRESH_FAMILIES_PREFIX}{user_data.get('id')}", family_id)
    redis_client.expire(f"{USER_REFRESH_FAMILIES_PREFIX}{user_data.get('id')}", effective_refresh_ttl)
    redis_client.expire(f"{REFRESH_USED_PREFIX}{family_id}", effective_refresh_ttl)

    return TokenPair(
        access_token=access_token,
        refresh_token=refresh_token,

        token_type=TOKEN_TYPE_BEARER,
        expires_in=access_ttl,
        refresh_expires_in=effective_refresh_ttl,
        expires_at=access_expires_at,
        refresh_expires_at=refresh_expires_at,
        remember_me=bool(remember_me),
        access_claims=access_claims,
        refresh_claims=refresh_claims,
        cookie_metadata=_build_cookie_metadata(effective_refresh_ttl),
    )


def issue_project_token_pair(
    *,
    user: Any,
    project: Any,
    permissions: Optional[List[str]] = None,
    groups: Optional[List[str]] = None,
    group_ids: Optional[List[str]] = None,
    remember_me: bool = False,
) -> TokenPair:
    project_data = _as_mapping(project)
    return _issue_token_pair(
        user=user,
        project=project,
        scope=AUTH_SCOPE_PROJECT,
        collection=project_data.get("project_hash"),
        permissions=permissions,
        groups=groups,
        group_ids=group_ids,
        remember_me=remember_me,
    )


def issue_platform_token_pair(
    *,
    user: Any,
    permissions: Optional[List[str]] = None,
    groups: Optional[List[str]] = None,
    remember_me: bool = False,
) -> TokenPair:
    return _issue_token_pair(
        user=user,
        project=None,
        scope=AUTH_SCOPE_PLATFORM,
        collection=PLATFORM_COLLECTION_SENTINEL,
        permissions=permissions or [],
        groups=groups or [],
        remember_me=remember_me,
    )


def _auth_unauthorized(detail: str) -> HTTPException:
    return HTTPException(status_code=401, detail=detail)


def _require_matching_generation(claims, session, family):
    generation = claims.get("auth_generation")
    if (type(generation) is not int or generation < 1
            or generation != session.get("auth_generation")
            or generation != family.get("auth_generation")
            or claims.get("session_id") != family.get("session_id")
            or family.get("family_id") != session.get("family_id")
            or family.get("user_id") != session.get("user_id")
            or family.get("user_hash") != session.get("user_hash")):
        raise _auth_unauthorized("Sign-in generation unavailable")


def _require_claim_session_match(claims: Dict[str, Any], session: Dict[str, Any]) -> None:
    comparisons = {
        "jti": session.get("access_jti"),
        "session_id": session.get("session_id"),
        "family_id": session.get("family_id"),
        "user_hash": session.get("user_hash"),
        "scope": session.get("scope"),
    }
    for claim_name, session_value in comparisons.items():
        if str(claims.get(claim_name)) != str(session_value):
            raise _auth_unauthorized(f"Access token/session mismatch: {claim_name}")

    expected_collection = session.get("collection")
    if expected_collection is None:
        expected_collection = (
            PLATFORM_COLLECTION_SENTINEL
            if session.get("scope") == AUTH_SCOPE_PLATFORM
            else session.get("project_hash")
        )
    if str(claims.get("collection")) != str(expected_collection):
        raise _auth_unauthorized("Access token/session mismatch: collection")


def _require_active_family(claims: Dict[str, Any], session: Dict[str, Any]) -> Dict[str, Any]:
    family_id = str(claims.get("family_id"))
    access_jti = str(claims.get("jti"))
    family = _get_json(f"{REFRESH_FAMILY_PREFIX}{family_id}")

    if not family:
        raise _auth_unauthorized("Refresh family missing")
    if family.get("status") != "active" or is_refresh_family_revoked(family_id):
        raise _auth_unauthorized("Refresh family revoked")
    _require_matching_generation(claims, session, family)
    if family.get("current_access_jti") and str(family.get("current_access_jti")) != access_jti:
        raise _auth_unauthorized("Access session revoked")
    if family.get("user_hash") and str(family.get("user_hash")) != str(session.get("user_hash")):
        raise _auth_unauthorized("Refresh family/session mismatch: user")
    if family.get("scope") and str(family.get("scope")) != str(session.get("scope")):
        raise _auth_unauthorized("Refresh family/session mismatch: scope")
    if session.get("scope") == AUTH_SCOPE_PROJECT and str(family.get("project_hash")) != str(session.get("project_hash")):
        raise _auth_unauthorized("Refresh family/session mismatch: project")

    return family


def _login_from_context(access_token: str, session: Dict[str, Any], context: AuthContext) -> Any:
    from src.Util.Models import EnhancedUserLogin, ProjectSummary

    project = context.project
    project_hash = session.get("project_hash") if context.scope == AUTH_SCOPE_PROJECT else None
    project_name = session.get("project_name") if context.scope == AUTH_SCOPE_PROJECT else None
    project_id = session.get("project_id") if context.scope == AUTH_SCOPE_PROJECT else None
    if project is not None:
        project_hash = _field(project, "project_hash", project_hash)
        project_name = _field(project, "project_name", project_name)
        project_id = _field(project, "id", project_id)

    available_projects = []
    for available_project in context.available_projects or []:
        project_hash_value = _field(available_project, "project_hash")
        project_id_value = _field(available_project, "id", _field(available_project, "project_id", project_hash_value))
        project_name_value = _field(available_project, "project_name", "")
        if not project_hash_value or not project_id_value:
            continue
        available_projects.append(ProjectSummary(
            id=str(project_id_value),
            project_hash=str(project_hash_value),
            project_name=str(project_name_value or ""),
            project_description=_field(available_project, "project_description", None),
            project_group_name=str(_field(available_project, "project_group_name", "")),
            permissions=list(_field(available_project, "permissions", []) or []),
        ))

    user_type_value = str(_field(context.user, "user_type") or session.get("user_type") or "consumer")

    session_plan = None
    if context.scope == AUTH_SCOPE_PROJECT and user_type_value == "consumer" and project_id:
        from src.Util.session_plan import resolve_session_plan
        session_plan = resolve_session_plan(str(session.get("user_id")), str(project_id))

    return EnhancedUserLogin(
        user_hash=str(session.get("user_hash")),
        scope=context.scope,
        project_hash=project_hash,
        project_name=project_name,
        access_token=access_token,
        session_length=0,
        user_id=str(session.get("user_id")),
        username=session.get("username") or _field(context.user, "username"),
        project_id=project_id,
        groups=context.groups,
        permissions=context.permissions,
        available_projects=available_projects,
        user_type=user_type_value,
        plan=session_plan,
    )


def validate_access_session(
    access_token: str,
    *,
    get_user_by_hash_fn: Optional[Callable[..., Any]] = None,
    get_project_by_hash_fn: Optional[Callable[[str], Any]] = None,
    check_admin_project_access_fn: Optional[Callable[[str, str], bool]] = None,
    get_user_groups_in_project_by_hash_fn: Optional[Callable[[str, str], Iterable[Any]]] = None,
    get_user_permissions_fn: Optional[Callable[[str], Iterable[str]]] = None,
    get_user_accessible_projects_fn: Optional[Callable[[str], Iterable[Any]]] = None,
) -> Any:
    """Canonical access-token validation path.

    JWT signature/type/required claims are validated before Redis state. The
    derived `session_full:{access_jti}` cache is consulted only after access
    session, refresh family, claim/session, and active context checks pass.
    """
    from src.Util.operation_session import current_operation

    operation = current_operation(access_token)
    if operation is not None:
        return operation.login
    claims = JWTTokenHandler.decode_access_token(access_token)
    access_jti = str(claims.get("jti"))
    session = _get_json(f"{SESSION_PREFIX}{access_jti}")
    if not session:
        raise _auth_unauthorized("Access session missing or revoked")

    _require_claim_session_match(claims, session)
    _require_active_family(claims, session)

    context = reconstruct_auth_context(
        session,
        get_user_by_hash_fn=get_user_by_hash_fn,
        get_project_by_hash_fn=get_project_by_hash_fn,
        check_admin_project_access_fn=check_admin_project_access_fn,
        get_user_groups_in_project_by_hash_fn=get_user_groups_in_project_by_hash_fn,
        get_user_permissions_fn=get_user_permissions_fn,
        get_user_accessible_projects_fn=get_user_accessible_projects_fn,
    )
    if context is None:
        raise _auth_unauthorized("User or auth context inactive")

    from src.Util.cache_manager import cache_manager

    cached = cache_manager.get_session_full(access_jti)
    if cached is not None and cached.user_type == _field(context.user, "user_type"):
        return cached

    login_data = _login_from_context(access_token, session, context)
    cache_manager.set_session_full(access_jti, login_data)
    return login_data


def authorize_oauth_session(
    *,
    record: Any,
    state_store: Any,
    complete: bool = False,
    get_user_by_hash_fn: Optional[Callable[..., Any]] = None,
    get_project_by_hash_fn: Optional[Callable[[str], Any]] = None,
    get_user_groups_in_project_by_hash_fn: Optional[Callable[[str, str], Iterable[Any]]] = None,
    get_user_permissions_fn: Optional[Callable[[str], Iterable[str]]] = None,
    get_user_accessible_projects_fn: Optional[Callable[[str], Iterable[Any]]] = None,
) -> None:
    """Authorize the original logical session, following its current access JTI.

    Completion's EXEC is the ordering point relative to revocation. For linking,
    the SQL write follows that authorization; Redis and SQL are not one transaction.
    A live access session is mandatory even if a refresh anchor survives expiry.
    """
    from src.Util.oauth_state import OAuthStateInvalidError, OAuthStateStoreUnavailable, fingerprint_oauth_value

    authorization = record.authorization
    if authorization is None:
        raise OAuthStateInvalidError("OAuth session authorization is missing")
    completion_key = state_store.completion_key(record.authorization_ref)
    family_key = f"{REFRESH_FAMILY_PREFIX}{authorization.family_id}"
    revoked_key = f"{REVOKED_FAMILY_PREFIX}{authorization.family_id}"
    marker_key = state_store.recent_reauth_key(user_id=authorization.user_id, session_id=authorization.session_id)
    for _ in range(3):
        try:
            with state_store.redis.pipeline(transaction=True) as pipe:
                pipe.watch(completion_key, family_key, revoked_key, marker_key)
                state_store.validate_completion(record, reader=pipe)
                family = _loads_json(pipe.get(family_key))
                if not family or family.get("status") != "active" or pipe.exists(revoked_key):
                    raise OAuthSessionAuthorizationDenied("family_revoked_or_missing")
                access_jti = str(family.get("current_access_jti") or "")
                if not access_jti:
                    raise OAuthSessionAuthorizationDenied("session_missing")
                session_key = f"{SESSION_PREFIX}{access_jti}"
                pipe.watch(session_key)
                session = _loads_json(pipe.get(session_key))
                # Rotation may have atomically moved the family while we selected
                # its session key. Retry the new pointer before classifying it.
                if _loads_json(pipe.get(family_key)) != family:
                    continue
                if not session:
                    raise OAuthSessionAuthorizationDenied("session_missing")
                if not family.get("auth_generation") or session.get("auth_generation") != family.get("auth_generation"):
                    raise OAuthSessionAuthorizationDenied("session_binding_changed")
                now = _utc_now()
                for payload in (family, session):
                    expires_at = _parse_datetime(payload.get("expires_at"))
                    if expires_at is None or expires_at <= now:
                        raise OAuthSessionAuthorizationDenied("session_expired")
                    for name in ("user_id", "user_hash", "family_id", "scope", "project_hash"):
                        if payload.get(name) != getattr(authorization, name):
                            raise OAuthSessionAuthorizationDenied("session_binding_changed")
                if (session.get("session_id") != authorization.session_id
                        or family.get("session_id") != authorization.session_id or session.get("access_jti") != access_jti
                        or session.get("refresh_jti") != family.get("current_refresh_jti")):
                    raise OAuthSessionAuthorizationDenied("session_binding_changed")
                proof = authorization.proof
                if record.purpose == "link":
                    if proof is None or not proof.authenticated_at_ms <= int(now.timestamp() * 1000) < proof.expires_at_ms:
                        raise OAuthSessionAuthorizationDenied("recent_auth_expired")
                    if proof.source == "marker":
                        raw = pipe.get(marker_key)
                        if (raw is None or pipe.pttl(marker_key) <= 0
                                or fingerprint_oauth_value(raw, length=64) != proof.marker_fingerprint):
                            raise OAuthSessionAuthorizationDenied("recent_auth_marker_changed")

                user = load_active_user(authorization.user_hash, session_payload=session, get_user_by_hash_fn=get_user_by_hash_fn)
                if (user is None or str(_field(user, "id")) != authorization.user_id
                        or not _valid_generation(user, session)):
                    raise OAuthSessionAuthorizationDenied("user_inactive_or_changed")
                context = reconstruct_auth_context(
                    session,
                    get_user_by_hash_fn=lambda *args, **kwargs: user,
                    get_project_by_hash_fn=get_project_by_hash_fn,
                    get_user_groups_in_project_by_hash_fn=get_user_groups_in_project_by_hash_fn,
                    get_user_permissions_fn=get_user_permissions_fn,
                    get_user_accessible_projects_fn=get_user_accessible_projects_fn,
                )
                if context is None:
                    raise OAuthSessionAuthorizationDenied("project_access_lost", project_access_denied=True)
                state_store.validate_completion(record, reader=pipe)
                marker_write = None
                if complete and record.purpose == "reauth":
                    marker_write = state_store.recent_reauth_write(
                        user_id=authorization.user_id, session_id=authorization.session_id,
                    )
                pipe.multi()
                if complete:
                    pipe.delete(completion_key)
                    if marker_write is not None:
                        key, value, expires_at_ms = marker_write
                        pipe.set(key, value, pxat=expires_at_ms)
                else:
                    # Execute even this read-only preflight to validate WATCH.
                    pipe.ping()
                pipe.execute()
                return
        except WatchError:
            continue
        except (OAuthSessionAuthorizationDenied, OAuthStateInvalidError, OAuthStateStoreUnavailable):
            raise
        except (ValueError, TypeError, KeyError) as exc:
            raise OAuthSessionAuthorizationDenied("session_record_invalid") from exc
        except Exception as exc:
            raise OAuthStateStoreUnavailable("OAuth session authorization is unavailable") from exc
    raise OAuthSessionAuthorizationDenied("session_changed_during_authorization")


def _require_refresh_claim_session_match(claims: Dict[str, Any], family: Dict[str, Any], session: Dict[str, Any]) -> None:
    comparisons = {
        "session_id": session.get("session_id"),
        "family_id": family.get("family_id"),
        "user_hash": session.get("user_hash"),
        "scope": session.get("scope"),
    }
    for claim_name, expected in comparisons.items():
        if str(claims.get(claim_name)) != str(expected):
            raise _auth_unauthorized(f"Refresh token/session mismatch: {claim_name}")

    if session.get("refresh_jti") and str(claims.get("jti")) != str(session.get("refresh_jti")):
        raise _auth_unauthorized("Refresh token/session mismatch: refresh_jti")

    if family.get("current_refresh_jti") and str(claims.get("jti")) != str(family.get("current_refresh_jti")):
        raise _auth_unauthorized("Refresh token/family mismatch: current_refresh_jti")

    expected_collection = (
        PLATFORM_COLLECTION_SENTINEL
        if session.get("scope") == AUTH_SCOPE_PLATFORM
        else (session.get("collection") or session.get("project_hash"))
    )
    if str(claims.get("collection")) != str(expected_collection):
        raise _auth_unauthorized("Refresh token/session mismatch: collection")


def _build_rotated_pair(
    *,
    refresh_claims: Dict[str, Any],
    old_session: Dict[str, Any],
    family: Dict[str, Any],
    context: AuthContext,
) -> tuple[TokenPair, Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    now = _utc_now()
    access_ttl = int(JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60)
    access_expires_at = now + timedelta(seconds=access_ttl)
    remember_me = bool(family.get("remember_me") or old_session.get("remember_me", False))
    if remember_me:
        refresh_expires_at = _parse_datetime(family.get("absolute_expires_at") or family.get("expires_at"))
        if refresh_expires_at is None:
            raise _auth_unauthorized("Refresh family expiry unavailable")
        refresh_ttl = _seconds_until(refresh_expires_at, now)
        if refresh_ttl <= 0:
            raise _auth_unauthorized("Refresh family expired")
        absolute_expires_at = refresh_expires_at.isoformat()
    else:
        refresh_ttl = int(family.get("refresh_ttl_seconds") or REFRESH_FAMILY_TTL_SECONDS)
        refresh_expires_at = compute_refresh_expires_at(now, refresh_ttl)
        absolute_expires_at = None

    family_id = str(refresh_claims["family_id"])
    session_id = str(refresh_claims["session_id"])
    # The session context wins over the presented token's scope claim. Without a
    # project switch the two are identical (``_require_refresh_claim_session_match``
    # compares them); with one, the caller has already re-scoped and re-authorized
    # the context, so reading the claim here would silently ignore the switch.
    scope = str(old_session.get("scope") or refresh_claims.get("scope") or AUTH_SCOPE_PROJECT)
    collection = (
        PLATFORM_COLLECTION_SENTINEL
        if scope == AUTH_SCOPE_PLATFORM
        else (old_session.get("project_hash") or old_session.get("collection"))
    )
    access_jti = str(uuid4())
    refresh_jti = str(uuid4())
    # Rotation (refresh or project switch) is not a sign-in: keep the family's original
    # sign-in time so a refresh can never satisfy a recent-authentication check. Families
    # issued before auth_time existed carry none, and fail those checks closed.
    auth_time = family.get("auth_time") or old_session.get("auth_time")

    access_token = JWTTokenHandler.create_access_token(
        session_id=session_id,
        user_hash=str(old_session.get("user_hash")),
        collection=collection,
        scope=scope,
        jti=access_jti,
        family_id=family_id,
        auth_generation=family["auth_generation"],
        auth_time=auth_time,
    )
    refresh_token = JWTTokenHandler.create_refresh_token(
        session_id=session_id,
        user_hash=str(old_session.get("user_hash")),
        collection=collection,
        scope=scope,
        jti=refresh_jti,
        family_id=family_id,
        auth_generation=family["auth_generation"],
        expires_delta=timedelta(seconds=refresh_ttl),
    )
    access_claims = JWTTokenHandler.decode_access_token(access_token)
    new_refresh_claims = JWTTokenHandler.decode_refresh_token(refresh_token)

    project = context.project
    session_payload = dict(old_session)
    session_payload.update({
        "access_jti": access_jti,
        "session_id": session_id,
        "family_id": family_id,
        "refresh_jti": refresh_jti,
        "scope": scope,
        "collection": collection,
        "permissions": list(context.permissions),
        "groups": list(context.groups),
        "user_group_names": list(context.groups),
        "issued_at": now.isoformat(),
        "auth_time": auth_time,
        "expires_at": access_expires_at.isoformat(),
        "remember_me": remember_me,
        "refresh_ttl_seconds": refresh_ttl,
        "absolute_expires_at": absolute_expires_at,
    })
    if scope == AUTH_SCOPE_PLATFORM:
        session_payload.update({
            "project_id": None,
            "project_hash": None,
            "project_name": None,
        })
    elif project is not None:
        session_payload.update({
            "project_id": _field(project, "id", session_payload.get("project_id")),
            "project_hash": _field(project, "project_hash", session_payload.get("project_hash")),
            "project_name": _field(project, "project_name", session_payload.get("project_name")),
        })

    family_payload_updates = {
        "current_refresh_jti": refresh_jti,
        "current_access_jti": access_jti,
        "updated_at": now.isoformat(),
        "expires_at": refresh_expires_at.isoformat(),
        "remember_me": remember_me,
        "refresh_ttl_seconds": refresh_ttl,
        "absolute_expires_at": absolute_expires_at,
        "scope": scope,
        "project_id": session_payload.get("project_id") if scope == AUTH_SCOPE_PROJECT else None,
        "project_hash": session_payload.get("project_hash") if scope == AUTH_SCOPE_PROJECT else None,
    }
    refresh_payload = {
        "refresh_jti": refresh_jti,
        "family_id": family_id,
        "user_id": session_payload.get("user_id"),
        "token_hash": hash_refresh_token(refresh_token),
        "status": "current",
        "parent_jti": str(refresh_claims["jti"]),
        "child_jti": None,
        "issued_at": now.isoformat(),
        "used_at": None,
        "expires_at": refresh_expires_at.isoformat(),
        "remember_me": remember_me,
        "refresh_ttl_seconds": refresh_ttl,
        "absolute_expires_at": absolute_expires_at,
    }

    return (
        TokenPair(
            access_token=access_token,
            refresh_token=refresh_token,

            token_type=TOKEN_TYPE_BEARER,
            expires_in=access_ttl,
            refresh_expires_in=refresh_ttl,
            expires_at=access_expires_at,
            refresh_expires_at=refresh_expires_at,
            remember_me=remember_me,
            access_claims=access_claims,
            refresh_claims=new_refresh_claims,
            cookie_metadata=_build_cookie_metadata(refresh_ttl),
        ),
        session_payload,
        family_payload_updates,
        refresh_payload,
    )


def _refresh_rotation_denial(family_id: str, refresh_jti: str) -> HTTPException:
    """Classify a non-current refresh presentation and build its 401.

    ``classify_refresh_token_state`` owns the side effects (family revocation on
    genuine reuse); this only chooses the message, so a duplicate inside the
    grace window is reported as retryable instead of as reuse.
    """
    state = classify_refresh_token_state(family_id, refresh_jti)
    if state == "replayed":
        return _auth_unauthorized(
            "Refresh token already rotated; retry with the current refresh token"
        )
    return _auth_unauthorized("Refresh token reused or revoked")


def rotate_refresh_family(
    refresh_token: str,
    *,
    target_project: Optional[Any] = None,
    get_user_by_hash_fn: Optional[Callable[..., Any]] = None,
    get_project_by_hash_fn: Optional[Callable[[str], Any]] = None,
    check_admin_project_access_fn: Optional[Callable[[str, str], bool]] = None,
    get_user_groups_in_project_by_hash_fn: Optional[Callable[[str, str], Iterable[Any]]] = None,
    get_user_permissions_fn: Optional[Callable[[str], Iterable[str]]] = None,
    get_user_accessible_projects_fn: Optional[Callable[[str], Iterable[Any]]] = None,
) -> RefreshRotation:
    """Rotate the current refresh token and issue a new token pair.

    The presented refresh token is single-use. Non-current/used/revoked refresh
    records revoke the whole family before failing closed.
    """
    claims = JWTTokenHandler.decode_refresh_token(refresh_token)
    family_id = str(claims["family_id"])
    refresh_jti = str(claims["jti"])
    family_key = f"{REFRESH_FAMILY_PREFIX}{family_id}"
    token_key = f"{REFRESH_TOKEN_PREFIX}{refresh_jti}"
    used_key = f"{REFRESH_USED_PREFIX}{family_id}"
    anchor_key = _refresh_anchor_key(family_id)
    revoked_key = f"{REVOKED_FAMILY_PREFIX}{family_id}"

    family = _get_json(family_key)
    token_record = _get_json(token_key)
    if not family or not token_record:
        raise _auth_unauthorized("Invalid refresh token")

    if family.get("status") != "active" or is_refresh_family_revoked(family_id):
        raise _auth_unauthorized("Refresh family revoked")

    if token_record.get("token_hash") != hash_refresh_token(refresh_token):
        raise _auth_unauthorized("Invalid refresh token")

    if family.get("current_refresh_jti") != refresh_jti or token_record.get("status") != "current":
        raise _refresh_rotation_denial(family_id, refresh_jti)

    old_access_jti = str(family.get("current_access_jti") or "")
    old_session = _get_json(f"{SESSION_PREFIX}{old_access_jti}") if old_access_jti else None
    anchor = _get_json(anchor_key)

    if old_session:
        context_session = dict(old_session)
    elif anchor is not None:
        if not _anchor_matches_claims_and_family(anchor, claims, family):
            raise _auth_unauthorized("Refresh token/session mismatch: anchor")
        context_session = _anchor_to_session_seed(anchor, claims, family)
    else:
        revoke_refresh_family(family_id, reason="missing_refresh_context")
        raise _auth_unauthorized("Refresh context unavailable; re-login required")

    _require_matching_generation(claims, context_session, family)
    _require_refresh_claim_session_match(claims, family, context_session)
    if target_project is not None:
        context_session.update({
            "scope": AUTH_SCOPE_PROJECT,
            "project_id": _field(target_project, "id"),
            "project_hash": _field(target_project, "project_hash"),
            "project_name": _field(target_project, "project_name", None),
            "collection": _field(target_project, "project_hash"),
        })

    context = reconstruct_auth_context(
        context_session,
        get_user_by_hash_fn=get_user_by_hash_fn,
        get_project_by_hash_fn=get_project_by_hash_fn,
        check_admin_project_access_fn=check_admin_project_access_fn,
        get_user_groups_in_project_by_hash_fn=get_user_groups_in_project_by_hash_fn,
        get_user_permissions_fn=get_user_permissions_fn,
        get_user_accessible_projects_fn=get_user_accessible_projects_fn,
    )
    if context is None:
        raise _auth_unauthorized("User or auth context inactive")

    token_pair, new_session, family_updates, new_refresh_record = _build_rotated_pair(
        refresh_claims=claims,
        old_session=context_session,
        family=family,
        context=context,
    )
    login_data = _login_from_context(token_pair.access_token, new_session, context)
    old_token_record = dict(token_record)
    now = _utc_now().isoformat()
    old_token_record.update({
        "status": "used",
        "used_at": now,
        "child_jti": token_pair.refresh_claims["jti"],
    })
    new_family = dict(family)
    new_family.update(family_updates)
    new_anchor = _build_refresh_anchor_payload(
        session_payload=new_session,
        family_payload=new_family,
    )

    new_access_jti = token_pair.access_claims["jti"]
    new_refresh_jti = token_pair.refresh_claims["jti"]
    refresh_cache_ttl = token_pair.refresh_expires_in
    user_id = new_session.get("user_id")

    try:
        with redis_client.pipeline(transaction=True) as pipe:
            pipe.watch(family_key, token_key, anchor_key, revoked_key)
            watched_family = _loads_json(pipe.get(family_key))
            watched_token = _loads_json(pipe.get(token_key))
            watched_revoked = pipe.get(revoked_key)
            if (
                not watched_family
                or not watched_token
                or watched_revoked is not None
                or watched_family.get("status") != "active"
                or watched_family.get("current_refresh_jti") != refresh_jti
                or watched_token.get("status") != "current"
                or watched_token.get("token_hash") != hash_refresh_token(refresh_token)
            ):
                pipe.unwatch()
                raise _refresh_rotation_denial(family_id, refresh_jti)

            pipe.multi()
            pipe.set(token_key, json.dumps(old_token_record, default=_json_default), ex=refresh_cache_ttl)
            pipe.sadd(used_key, refresh_jti)
            pipe.expire(used_key, refresh_cache_ttl)
            pipe.set(f"{REFRESH_TOKEN_PREFIX}{new_refresh_jti}", json.dumps(new_refresh_record, default=_json_default), ex=refresh_cache_ttl)
            pipe.set(family_key, json.dumps(new_family, default=_json_default), ex=refresh_cache_ttl)
            pipe.set(f"{SESSION_PREFIX}{new_access_jti}", json.dumps(new_session, default=_json_default), ex=token_pair.expires_in)
            pipe.set(anchor_key, json.dumps(new_anchor, default=_json_default), ex=refresh_cache_ttl)
            pipe.delete(f"{SESSION_PREFIX}{old_access_jti}", f"{SESSION_FULL_PREFIX}{old_access_jti}")
            if user_id:
                # Drop the jti this rotation just retired. Without it the index
                # gains one dead member per refresh and never shrinks, and every
                # bulk revocation pays a Redis GET for each of them.
                if old_access_jti:
                    pipe.srem(f"{USER_SESSIONS_PREFIX}{user_id}", old_access_jti)
                pipe.sadd(f"{USER_SESSIONS_PREFIX}{user_id}", new_access_jti)
                pipe.expire(f"{USER_SESSIONS_PREFIX}{user_id}", refresh_cache_ttl)
                pipe.sadd(f"{USER_REFRESH_FAMILIES_PREFIX}{user_id}", family_id)
                pipe.expire(f"{USER_REFRESH_FAMILIES_PREFIX}{user_id}", refresh_cache_ttl)
            pipe.execute()
    except WatchError:
        raise _refresh_rotation_denial(family_id, refresh_jti)

    # The SQL authority may have changed between the first read and Redis EXEC.
    latest = load_active_user(str(new_session["user_hash"]), session_payload=new_session,
                              get_user_by_hash_fn=get_user_by_hash_fn)
    if latest is None or not _valid_generation(latest, new_session):
        revoke_refresh_family(family_id, reason="authority_changed")
        raise _auth_unauthorized("User or auth context inactive")

    logger.info(
        "refresh_family_rotated",
        extra={
            "event": "refresh_family_rotated",
            "family_prefix": _id_prefix(family_id),
            "user_prefix": _id_prefix(user_id),
            "scope": str(new_session.get("scope")),
            "project_switched": target_project is not None,
        },
    )

    return RefreshRotation(
        token_pair=token_pair,
        login_data=login_data,
        session_payload=new_session,
        family_payload=new_family,
        old_access_jti=old_access_jti,
        old_refresh_jti=refresh_jti,
        auth_context=context,
    )


def revoke_access_session(access_jti: str) -> None:
    # Access-session revocation is intentionally access-only. True logout or
    # user/session termination must revoke the refresh family so its anchor and
    # tombstone are updated consistently.
    redis_client.delete(f"{SESSION_PREFIX}{access_jti}", f"{SESSION_FULL_PREFIX}{access_jti}")


def _default_has_project_access(user_id: str, project_id: str) -> bool:
    from src.Util.db.db_users import get_user_project_access

    return bool(get_user_project_access(user_id, project_id))


def revoke_project_sessions_losing_access(
    *,
    user_ids: Iterable[str],
    project_ids: Iterable[str],
    reason: str,
    has_project_access_fn: Callable[[str, str], bool] = _default_has_project_access,
) -> RevocationSummary:
    """Revoke active project sessions that no longer have a valid direct chain.

    Candidate sessions are limited by user index and current project. Each
    affected session is checked after the DB mutation so alternate direct chains
    preserve valid sessions. Revocation always deletes both `session:*` and
    `session_full:*`; refresh families are also revoked when a family id exists.
    """
    summary = RevocationSummary()
    candidate_user_ids = {str(user_id) for user_id in user_ids or [] if user_id is not None}
    candidate_project_ids = {str(project_id) for project_id in project_ids or [] if project_id is not None}
    if not candidate_user_ids or not candidate_project_ids:
        return summary

    for user_id in candidate_user_ids:
        session_index_key = f"{USER_SESSIONS_PREFIX}{user_id}"
        for access_jti in _decode_set_members(redis_client.smembers(session_index_key)):
            summary.sessions_seen += 1
            session_key = f"{SESSION_PREFIX}{access_jti}"
            session_payload = _get_json(session_key)
            if not session_payload:
                summary.sessions_missing += 1
                redis_client.srem(session_index_key, access_jti)
                continue

            current_project_id = session_payload.get("project_id")
            if current_project_id is None or str(current_project_id) not in candidate_project_ids:
                summary.sessions_skipped += 1
                continue

            if has_project_access_fn(str(session_payload.get("user_id") or user_id), str(current_project_id)):
                summary.sessions_preserved += 1
                continue

            family_id = session_payload.get("family_id")
            if family_id:
                revoke_refresh_family(str(family_id), reason=reason)
                summary.families_revoked += 1

            revoke_access_session(str(access_jti))
            redis_client.srem(session_index_key, access_jti)
            summary.sessions_revoked += 1

    return summary


def is_refresh_family_revoked(family_id: str) -> bool:
    family = _get_json(f"{REFRESH_FAMILY_PREFIX}{family_id}")
    if family and family.get("status") in {"revoked", "reused", "expired"}:
        return True
    return redis_client.get(f"{REVOKED_FAMILY_PREFIX}{family_id}") is not None


def revoke_refresh_family(family_id: str, reason: str = "revoked") -> None:
    now = _utc_now().isoformat()
    family_key = f"{REFRESH_FAMILY_PREFIX}{family_id}"
    family = _get_json(family_key) or {"family_id": family_id}
    cache_ttl = _cache_ttl_for_family(family)
    family["status"] = "reused" if reason == "refresh_reuse" else "revoked"
    family["revoked_at"] = now
    family["revocation_reason"] = reason
    _set_json(family_key, family, cache_ttl)
    _set_json(f"{REVOKED_FAMILY_PREFIX}{family_id}", {"family_id": family_id, "reason": reason, "revoked_at": now}, cache_ttl)
    redis_client.delete(_refresh_anchor_key(family_id))
    logger.log(
        logging.WARNING if reason == "refresh_reuse" else logging.INFO,
        "refresh_family_revoked",
        extra={
            "event": "refresh_family_revoked",
            "family_prefix": _id_prefix(family_id),
            "user_prefix": _id_prefix(family.get("user_id")),
            "reason": str(reason),
        },
    )

    access_jtis = set()
    if family.get("current_access_jti"):
        access_jtis.add(family["current_access_jti"])
    user_id = family.get("user_id")
    if user_id:
        access_jtis.update(_decode_set_members(redis_client.smembers(f"{USER_SESSIONS_PREFIX}{user_id}")))

    for access_jti in access_jtis:
        session = _get_json(f"{SESSION_PREFIX}{access_jti}")
        if session is None or session.get("family_id") == family_id:
            revoke_access_session(access_jti)


def _is_benign_refresh_replay(family: Dict[str, Any], token: Dict[str, Any], now: Optional[datetime] = None) -> bool:
    """Is this the token that was *just* rotated, re-presented moments later?

    A dropped response, an offline-to-online retry, or a second tab all produce
    the same wire event as a stolen-token replay: the previous refresh token,
    presented again. They are distinguishable by two facts a thief replaying an
    older token cannot fake together — the token's successor is still the
    family's current token, and it was consumed seconds ago.

    A benign replay is still refused (the caller gets 401 and no tokens); the
    only thing this decides is whether the entire family is destroyed with it.
    """
    if REFRESH_REPLAY_GRACE_SECONDS <= 0:
        return False
    if token.get("status") != "used":
        return False

    child_jti = token.get("child_jti")
    if not child_jti or str(child_jti) != str(family.get("current_refresh_jti") or ""):
        # An older ancestor, or a token whose successor was itself rotated away.
        # Only the immediately-previous token is ever treated as a duplicate.
        return False

    used_at = _parse_datetime(token.get("used_at"))
    if used_at is None:
        return False
    elapsed = ((now or _utc_now()) - used_at).total_seconds()
    return 0 <= elapsed <= REFRESH_REPLAY_GRACE_SECONDS


def classify_refresh_token_state(family_id: str, refresh_jti: str) -> str:
    family = _get_json(f"{REFRESH_FAMILY_PREFIX}{family_id}")
    token = _get_json(f"{REFRESH_TOKEN_PREFIX}{refresh_jti}")
    used_key = f"{REFRESH_USED_PREFIX}{family_id}"

    if not family or not token:
        return "invalid"
    if family.get("status") != "active" or is_refresh_family_revoked(family_id):
        return "revoked"
    if family.get("current_refresh_jti") == refresh_jti and token.get("status") == "current":
        return "current"
    if token.get("status") in {"used", "revoked"} or redis_client.sismember(used_key, refresh_jti):
        if _is_benign_refresh_replay(family, token):
            logger.warning(
                "refresh_token_replayed_within_grace",
                extra={
                    "event": "refresh_token_replayed_within_grace",
                    "family_prefix": _id_prefix(family_id),
                    "refresh_jti_prefix": _id_prefix(refresh_jti),
                    "user_prefix": _id_prefix(family.get("user_id")),
                    "grace_seconds": REFRESH_REPLAY_GRACE_SECONDS,
                },
            )
            return "replayed"
        logger.warning(
            "refresh_token_reuse_detected",
            extra={
                "event": "refresh_token_reuse_detected",
                "family_prefix": _id_prefix(family_id),
                "refresh_jti_prefix": _id_prefix(refresh_jti),
                "user_prefix": _id_prefix(family.get("user_id")),
                "token_status": str(token.get("status")),
            },
        )
        revoke_refresh_family(family_id, reason="refresh_reuse")
        return "reused"
    return "invalid"


def revoke_user_auth_state(user_id: str, reason: str = "user_revoked") -> None:
    session_key = f"{USER_SESSIONS_PREFIX}{user_id}"
    family_index_key = f"{USER_REFRESH_FAMILIES_PREFIX}{user_id}"
    for access_jti in _decode_set_members(redis_client.smembers(session_key)):
        revoke_access_session(access_jti)
    for family_id in _decode_set_members(redis_client.smembers(family_index_key)):
        revoke_refresh_family(family_id, reason=reason)
    redis_client.delete(session_key, family_index_key)
    # An MCP connection to another service does not hang from a session family.
    # This mark ends the ones authorized before it (src/mcp_auth/issuer.py).
    redis_client.set(
        f"{USER_AUTH_REVOKED_PREFIX}{user_id}",
        int(_utc_now().timestamp()),
        ex=USER_AUTH_REVOKED_TTL_SECONDS,
    )


def revoke_user_auth_state_except_current(
    user_id: str,
    *,
    current_access_token: str | None = None,
    current_access_jti: str | None = None,
    current_family_id: str | None = None,
    reason: str = "user_identity_changed",
) -> RevocationSummary:
    """Revoke a user's auth state while preserving the current session family.

    Email activation/removal/primary-change requirements need two behaviors:
    public token consumption revokes everything, while authenticated email
    management revokes all *other* sessions and keeps the caller's current
    session usable.  This helper is deliberately narrow and lives beside the
    full `revoke_user_auth_state(...)` primitive instead of changing it.
    """

    summary = RevocationSummary()
    if current_access_token and (not current_access_jti or not current_family_id):
        try:
            claims = JWTTokenHandler.decode_access_token(current_access_token)
            current_access_jti = current_access_jti or str(claims.get("jti") or "") or None
            current_family_id = current_family_id or str(claims.get("family_id") or "") or None
        except Exception:
            current_access_jti = current_access_jti or None
            current_family_id = current_family_id or None

    # If no current session can be proven, fall back to the existing full
    # revocation behavior required by public activation/reset flows.
    if not current_access_jti and not current_family_id:
        revoke_user_auth_state(user_id, reason=reason)
        return summary

    session_index_key = f"{USER_SESSIONS_PREFIX}{user_id}"
    family_index_key = f"{USER_REFRESH_FAMILIES_PREFIX}{user_id}"
    revoked_families: set[str] = set()

    for access_jti in _decode_set_members(redis_client.smembers(session_index_key)):
        summary.sessions_seen += 1
        if current_access_jti and str(access_jti) == str(current_access_jti):
            summary.sessions_preserved += 1
            continue

        session_payload = _get_json(f"{SESSION_PREFIX}{access_jti}")
        if not session_payload:
            summary.sessions_missing += 1
            redis_client.srem(session_index_key, access_jti)
            continue

        family_id = session_payload.get("family_id")
        if family_id and current_family_id and str(family_id) == str(current_family_id):
            # Same refresh family as the current session. Keep the family so the
            # caller can continue/refresh, but drop any stale sibling access JTI.
            revoke_access_session(str(access_jti))
            redis_client.srem(session_index_key, access_jti)
            summary.sessions_revoked += 1
            continue

        if family_id:
            family_key = str(family_id)
            if family_key not in revoked_families:
                revoke_refresh_family(family_key, reason=reason)
                revoked_families.add(family_key)
                redis_client.srem(family_index_key, family_key)
                summary.families_revoked += 1
            # Be defensive: family revocation should delete its current access
            # session, but this helper is already iterating a concrete sibling
            # access JTI. Delete it directly as well so incomplete/stale family
            # metadata cannot leave an alternate session alive after a password
            # change or email-identity mutation.
            revoke_access_session(str(access_jti))
        else:
            revoke_access_session(str(access_jti))

        redis_client.srem(session_index_key, access_jti)
        summary.sessions_revoked += 1

    for family_id in _decode_set_members(redis_client.smembers(family_index_key)):
        family_key = str(family_id)
        if current_family_id and family_key == str(current_family_id):
            summary.sessions_preserved += 1
            continue
        if family_key in revoked_families:
            continue
        revoke_refresh_family(family_key, reason=reason)
        revoked_families.add(family_key)
        redis_client.srem(family_index_key, family_key)
        summary.families_revoked += 1

    return summary
