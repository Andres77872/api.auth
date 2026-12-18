"""
Authentication Routes

Handles user authentication, registration, and session management
for the group-based multi-project authentication system.
"""

import asyncio
from functools import wraps
import logging
import time
from typing import Optional, Any
import json
import secrets
from datetime import datetime, timezone
from unittest.mock import Mock

from fastapi import APIRouter, Form, HTTPException, Depends, Response, Request
from fastapi.responses import JSONResponse
from starlette.background import BackgroundTasks
from fastapi.security import HTTPAuthorizationCredentials

from src.Util.Models import (
    LoginResponse, RegisterResponse, ValidateSessionResponse, ValidateApiKeyResponse,
    ApiKeyInfo, LogoutResponse, SwitchProjectResponse, CheckAvailabilityResponse,
    UserInfo, ProjectInfo, UserGroupInfo, ChangePasswordRequest, ChangePasswordResponse,
)
from src.Util.security import HTTPBearerOrCookie, extract_refresh_token_from_request
from src.Util.decorators import log_and_handle_errors, log_unauthenticated_operation
from src.Util.log_context_models import LogContext, UnauthenticatedLogContext
from src.Util.activity_logger import ActivityType
from src.Util.error_handler import (
    AuthenticationError, AuthorizationError, ValidationError, NotFoundError,
    ConflictError, ErrorCode,
    mask_uuid, create_invalid_current_password_error,
    create_change_password_rate_limit_error, rate_limit_headers,
)
from src.Util.db_error_wrapper import handle_db_operation
from src.Util.db import (
    db_email,
    check_username_email_available,
    get_user_by_hash,
    get_user_by_credentials,
    enhanced_register,
    get_user_group_by_hash,
    change_user_password,
)
from src.Util.db.db_user_groups import get_projects_for_user_group

# Configure logging
logger = logging.getLogger(__name__)

# Initialize router and security
router = APIRouter(prefix="/auth", tags=["Authentication"])
security = HTTPBearerOrCookie()

# Cookie settings
COOKIE_NAME = "access_token"
COOKIE_MAX_AGE = 72 * 60 * 60  # 72 hours (3 days)

# NEW: low-level dependencies for session storage & JWT
from src.Util.db_config import redis_client  # Central redis client
from src.Util.JWT_Security import JWTTokenHandler

# NEW: helpers aligned with the group-based schema
from src.Util.db.db_user_groups import get_user_accessible_projects, get_user_groups_for_user, get_user_groups_in_project, get_user_groups_in_project_by_hash
from src.Util.db.db_projects import get_project_by_hash
from src.Util.db.db_users import check_admin_multi_project_access, get_admin_project_assignments_with_details
from src.Util.auth_flow import require_recent_reauthentication, resolve_target_project
from src.Util.session_issue import (
    project_is_auth_accessible as _project_is_auth_accessible,
    record_sign_in as _record_sign_in,
    set_token_pair_cookies as _set_token_pair_cookies,
)
from src.Util.auth_cleanup import cleanup_committed_auth
from src.Util.auth_lifecycle import issue_platform_token_pair, issue_project_token_pair, rotate_refresh_family, revoke_refresh_family, session_binding, validate_access_session
from src.Util.db.db_enhanced import validate_session as validate_enhanced_session
from src.middleware.authentication import validate_api_key_context
from src.Util.email.rate_limit import EmailRateLimiter, RateLimitExceeded
from src.Util.email.route_support import (
    EMAIL_LINK_ERROR_RESPONSES,
    PUBLIC_BASE_URL_HEADER_PARAMETER,
    client_ip,
    email_change_notice,
    db_bool,
    generic_accepted_response,
    hash_route_value,
    idempotency_kwargs,
    load_route_email_config,
    make_link_token_and_payload,
    parse_presented_token,
    prepare_idempotency,
    public_base_url,
    rate_limited_response,
    read_request_payload,
    token_from_request_payload,
    user_agent,
)
from src.Util.email.security import hash_link_token, normalize_email
from src.Util.password_security import assert_password_policy, hash_password
from src.Util.password_work import PasswordWorkLimiter, PasswordWorkPool

# ---------------------------------------------------------------------------
# Session helpers (group-based, no user_projects table required)
# ---------------------------------------------------------------------------

def _get_refresh_family(family_id: str) -> Optional[dict]:
    """Fetch refresh family metadata from Redis."""
    raw = redis_client.get(f"refresh_family:{family_id}")
    if not raw:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode()
    return json.loads(raw)


def _route_refresh_groups(user_id: str, project_hash: str):
    try:
        groups = get_user_groups_in_project_by_hash(user_id, project_hash)
        if groups:
            return groups
    except Exception:
        logger.debug("Falling back to user groups for refresh context", exc_info=True)
    try:
        project = get_project_by_hash(project_hash)
        if project:
            groups = get_user_groups_in_project(user_id, project.id)
            if groups:
                return groups
    except Exception:
        logger.debug("Falling back to user-wide groups for refresh context", exc_info=True)
    return get_user_groups_for_user(user_id)


def _project_info_from_any(project: Any) -> Optional[ProjectInfo]:
    project_hash = getattr(project, "project_hash", None)
    if not project_hash and isinstance(project, dict):
        project_hash = project.get("project_hash")
    if not project_hash:
        return None
    project_name = getattr(project, "project_name", None)
    project_description = getattr(project, "project_description", None)
    if isinstance(project, dict):
        project_name = project.get("project_name", project_name)
        project_description = project.get("project_description", project_description)
    return ProjectInfo(
        project_hash=project_hash,
        project_name=project_name or "",
        project_description=project_description,
    )


def _deny_project_auth(project_hash: str) -> None:
    raise AuthorizationError(
        message="Access denied to requested project",
        error_code=ErrorCode.PROJECT_ACCESS_DENIED,
        details={"project_hash": mask_uuid(project_hash)},
    )


def _mark_sign_in_project(request: Optional[Request], project: Any) -> None:
    """Attribute a completed sign-in to the project it entered.

    Call it once access to ``project`` is checked and the session is issued. The decorator
    stores the project as the activity row's ``project_id`` and ``affected_project_id``,
    and the API audit row gets the same ``affected_project_id``, so the project's activity
    feed lists the sign-in.
    """
    project_id = _string_attr(project, "id")
    if request is not None and project_id:
        request.state.audit_affected_project_id = project_id


def _admin_accessible_project_infos(user_id: str) -> list[ProjectInfo]:
    assignments = get_admin_project_assignments_with_details(user_id)
    project_infos = []
    seen_hashes = set()
    for assignment in assignments or []:
        project_hash = assignment.get("project_hash") if isinstance(assignment, dict) else getattr(assignment, "project_hash", None)
        if not project_hash or project_hash in seen_hashes:
            continue
        seen_hashes.add(project_hash)
        project_infos.append(ProjectInfo(
            project_hash=project_hash,
            project_name=(assignment.get("project_name") if isinstance(assignment, dict) else getattr(assignment, "project_name", "")) or "",
            project_description=(assignment.get("project_description") if isinstance(assignment, dict) else getattr(assignment, "project_description", None)),
        ))
    return project_infos


def _user_group_infos_from_records(group_records) -> list[UserGroupInfo]:
    """Map reconstructed group rows onto the login response shape.

    Only rows carrying a real ``group_hash`` are emitted. Root/admin sessions
    have synthetic group labels with no backing row, so they yield an empty list
    — which is exactly what `/auth/login` returns for those user types. Echoing
    the group *name* into ``group_hash`` would hand clients a value that looks
    like a hash and is not one.
    """
    group_infos = []
    for group in group_records or []:
        group_hash = getattr(group, "group_hash", None)
        if isinstance(group, dict):
            group_hash = group.get("group_hash", group_hash)
        if not group_hash:
            continue
        group_name = getattr(group, "group_name", None)
        group_description = getattr(group, "group_description", None)
        if isinstance(group, dict):
            group_name = group.get("group_name", group_name)
            group_description = group.get("group_description", group_description)
        group_infos.append(UserGroupInfo(
            group_hash=str(group_hash),
            group_name=str(group_name or ""),
            description=group_description,
        ))
    return group_infos


def _login_response_from_rotation(rotation) -> LoginResponse:
    token_pair = rotation.token_pair
    login_data = rotation.login_data
    project_info = None
    if login_data.project_hash:
        project_info = ProjectInfo(
            project_hash=login_data.project_hash,
            project_name=login_data.project_name or "",
        )

    accessible_projects_info = [
        project_info_item
        for project_info_item in (_project_info_from_any(project) for project in (login_data.available_projects or []))
        if project_info_item is not None
    ]
    auth_context = getattr(rotation, "auth_context", None)
    user_groups_info = _user_group_infos_from_records(getattr(auth_context, "group_records", None))

    return LoginResponse(
        success=True,
        message="Token refreshed successfully",
        access_token=token_pair.access_token,
        refresh_token=token_pair.refresh_token,

        token_type=token_pair.token_type,
        expires_in=token_pair.expires_in,
        refresh_expires_in=token_pair.refresh_expires_in,
        expires_at=token_pair.expires_at,
        refresh_expires_at=token_pair.refresh_expires_at,
        remember_me=token_pair.remember_me,
        user=UserInfo(
            user_hash=login_data.user_hash,
            username=login_data.username or login_data.user_hash,
            # The session model carries no email, so take it from the user row
            # the rotation just re-read. Login populates this field; refresh
            # returning null for the same user reads as "email was removed".
            email=_string_attr(getattr(auth_context, "user", None), "email"),
            user_type=login_data.user_type,
        ),
        project=project_info,
        accessible_projects=accessible_projects_info,
        user_groups=user_groups_info,
        plan=login_data.plan,
        user_id=login_data.user_id,
    )


def _refresh_error_code_from_http_exception(exc: HTTPException) -> ErrorCode:
    """Map refresh lifecycle denials to refresh-specific public codes."""
    detail = str(exc.detail or "").lower()
    if "missing refresh token" in detail:
        return ErrorCode.REFRESH_TOKEN_MISSING
    if "mismatched refresh token" in detail or "does not match" in detail:
        return ErrorCode.REFRESH_TOKEN_MISMATCH
    if "invalid token type" in detail:
        return ErrorCode.TOKEN_TYPE_INVALID
    if "token expired" in detail:
        return ErrorCode.TOKEN_EXPIRED
    if "already rotated" in detail:
        return ErrorCode.REFRESH_TOKEN_REPLAYED
    if "reused" in detail:
        return ErrorCode.REFRESH_TOKEN_REUSED
    if "family revoked" in detail or "refresh family revoked" in detail:
        return ErrorCode.REFRESH_FAMILY_REVOKED
    if "mismatch" in detail:
        return ErrorCode.REFRESH_TOKEN_MISMATCH
    if "context inactive" in detail or "context unavailable" in detail or "session revoked" in detail:
        return ErrorCode.SESSION_REVOKED
    if "invalid refresh token" in detail or "invalid token" in detail or "missing required claim" in detail:
        return ErrorCode.REFRESH_TOKEN_INVALID
    return ErrorCode.REFRESH_TOKEN_INVALID


def _string_attr(value: Any, attr: str) -> Optional[str]:
    candidate = getattr(value, attr, None)
    return candidate if isinstance(candidate, str) and candidate else None


def _registration_token_pair(register_result: Any):
    """Return lifecycle credentials already issued by registration."""
    if _string_attr(register_result, "access_token") and _string_attr(register_result, "refresh_token"):
        return register_result
    return None


def _safe_log_email_activity(
    *,
    user_id: str | None,
    activity_type: ActivityType,
    details: dict[str, Any],
    request: Request | None,
    target_user_id: str | None = None,
) -> None:
    try:
        from src.Util.activity_logger import ActivityLogger

        ActivityLogger.log_activity(
            user_id=user_id,
            activity_type=activity_type.value,
            details=details,
            target_user_id=target_user_id,
            ip_address=client_ip(request),
            user_agent=user_agent(request),
        )
    except Exception:
        logger.debug("Email activity log failed", exc_info=True)


# Hide the ordinary cost difference between a real effect and a neutral no-op.
# The reset floor covers local password hashing without giving invalid proofs
# CPU time. Sleep only after the worker slot, SQL locks and connection are free.
PUBLIC_EMAIL_RECEIPT_SECONDS = 0.050
PUBLIC_RESET_RECEIPT_SECONDS = 0.200


def _neutral_receipt_timing(minimum: float):
    def decorate(handler):
        @wraps(handler)
        async def paced(*args, **kwargs):
            started = time.perf_counter()
            result = await handler(*args, **kwargs)
            if result.status_code == 202:
                result.headers["Cache-Control"] = "no-store"
                remaining = minimum - (time.perf_counter() - started)
                if remaining > 0:
                    await asyncio.sleep(remaining)
            return result

        return paced
    return decorate


def _check_email_send_rate_limit(*, request: Request, purpose: str, recipient_hash_hex_value: str, user_id: str | None = None):
    try:
        EmailRateLimiter().check_send_request(
            purpose=purpose,
            recipient_hash=recipient_hash_hex_value,
            user_id=user_id,
            ip_address=client_ip(request),
        )
    except RateLimitExceeded as exc:
        return rate_limited_response(exc)
    return None


def _check_email_consume_rate_limit(*, request: Request, purpose: str, lookup_id: str):
    try:
        EmailRateLimiter().check_consume_request(
            purpose=purpose,
            lookup_id=lookup_id,
            ip_address=client_ip(request),
        )
    except RateLimitExceeded as exc:
        return rate_limited_response(exc)
    return None


def _check_login_identifier_rate_limit(request: Request | None, identifier: str):
    if request is None:
        return None
    try:
        EmailRateLimiter().check_login_identifier_allowed(client_ip(request), identifier)
    except RateLimitExceeded as exc:
        return rate_limited_response(exc)
    return None


def _record_login_identifier_failure(request: Request | None, identifier: str) -> None:
    if request is None:
        return
    try:
        EmailRateLimiter().record_login_identifier_failure(client_ip(request), identifier)
    except Exception:
        logger.debug("Unable to record login identifier failure", exc_info=True)


async def _run_public_password_work(request: Request | None, operation):
    """Admit before DB work or identifier-specific counters; fail closed."""
    try:
        application = request.scope.get("app") if request is not None else None
        pool = getattr(getattr(application, "state", None), "password_work_pool", None)
        if not isinstance(pool, PasswordWorkPool):
            raise RateLimitExceeded(bucket="password_work_unavailable", retry_after=1, limit=0)

        def admitted_operation():
            # Redis I/O also stays off the event loop. Taking a bounded slot first
            # cannot create an unbounded admission queue during an outage.
            PasswordWorkLimiter().check_allowed(client_ip(request))
            return operation()

        return await pool.run(admitted_operation)
    except RateLimitExceeded as exc:
        return rate_limited_response(exc)


def _login_password_job(request: Request | None, username: str, password: str, error_context: str):
    limited = _check_login_identifier_rate_limit(request, username)
    if limited is not None:
        return limited
    user_record = handle_db_operation(
        lambda: get_user_by_credentials(username, password), error_context=error_context,
    )
    if not user_record:
        _record_login_identifier_failure(request, username)
        raise AuthenticationError(
            message="Invalid username or password", error_code=ErrorCode.INVALID_CREDENTIALS,
            details={"username": username},
        )
    return user_record


async def verify_login_password(request, username, password, error_context):
    return await _run_public_password_work(
        request, lambda: _login_password_job(request, username, password, error_context)
    )


def _change_password_rate_limited_response(exc: RateLimitExceeded) -> JSONResponse:
    retry_after = max(1, int(getattr(exc, "retry_after", 1) or 1))
    error = create_change_password_rate_limit_error(
        retry_after,
        details={"bucket": str(getattr(exc, "bucket", "change_password"))},
    )
    return JSONResponse(
        status_code=429,
        headers=rate_limit_headers(retry_after),
        content=error.to_dict(),
    )


def _check_change_password_attempt_rate_limit(
    *,
    request: Request,
    user_id: str,
    session_id: str | None,
) -> JSONResponse | None:
    try:
        EmailRateLimiter().check_change_password_attempt(
            user_id=user_id,
            session_id=session_id,
            ip_address=client_ip(request),
        )
    except RateLimitExceeded as exc:
        return _change_password_rate_limited_response(exc)
    return None


def _record_change_password_failure(*, request: Request, user_id: str) -> None:
    try:
        EmailRateLimiter().record_change_password_failure(
            user_id=user_id,
            ip_address=client_ip(request),
        )
    except Exception:
        logger.debug("Unable to record change-password failure bucket", exc_info=True)


def _decode_current_password_change_claims(
    credentials: HTTPAuthorizationCredentials,
) -> tuple[dict[str, Any], str, str]:
    try:
        claims = JWTTokenHandler.decode_access_token(credentials.credentials)
    except HTTPException as exc:
        raise AuthenticationError(
            message=str(exc.detail),
            error_code=ErrorCode.SESSION_INVALID,
        )

    current_access_jti = str(claims.get("jti") or "")
    current_family_id = str(claims.get("family_id") or "")
    if not current_access_jti or not current_family_id:
        raise AuthenticationError(
            message="Invalid or expired session",
            error_code=ErrorCode.SESSION_INVALID,
        )

    return claims, current_access_jti, current_family_id


def _record_auth_email_login_if_applicable(user_record: Any, identifier: str, request: Request | None) -> None:
    if "@" not in str(identifier or ""):
        return
    _safe_log_email_activity(
        user_id=getattr(user_record, "id", None),
        activity_type=ActivityType.AUTH_EMAIL_LOGIN,
        details={"identifier_type": "activated_email", "action": "login"},
        request=request,
        target_user_id=getattr(user_record, "id", None),
    )


def _token_hash_for_presented_token(*, purpose: str, lookup_id: str, secret: str, config) -> bytes:
    return hash_link_token(
        purpose=purpose,
        lookup_id=lookup_id,
        secret=secret,
        pepper=config.token_pepper_bytes,
    )


_IDEMPOTENCY_KEY_HEADER_PARAMETER = {
    "name": "Idempotency-Key",
    "in": "header",
    "required": False,
    "schema": {"type": "string"},
    "description": (
        "Optional client key. A repeat with the same key replays the stored `202` "
        "response without repeating side effects; malformed keys are ignored."
    ),
}

_ACCEPTED_202_RESPONSE = {
    "description": (
        "Neutral accepted body (`success`, `message`). The same body is returned for "
        "every outcome so callers cannot learn whether an account or token exists."
    ),
}

_EMAIL_RATE_LIMITED_429_RESPONSE = {
    "description": "Rate limited (`INT_7005`); see the `Retry-After` header.",
    "headers": {
        "Retry-After": {
            "description": "Seconds to wait before submitting another attempt.",
            "schema": {"type": "integer", "minimum": 1},
        },
    },
}

_LINK_TOKEN_PROPERTIES = {
    "token": {
        "type": "string",
        "description": "Link token from the emailed URL (`?token=`), in the form `<lookup_id>.<secret>`.",
    },
    "lookup_id": {
        "type": "string",
        "description": "Alternative to `token`: the part before the last `.`; send together with `secret`.",
    },
    "secret": {
        "type": "string",
        "description": "Alternative to `token`: the part after the last `.`; send together with `lookup_id`.",
    },
}


def _json_or_form_request_body(schema: dict, *, required: bool = True) -> dict:
    """OpenAPI requestBody for routes that parse JSON or form bodies themselves."""
    return {
        "required": required,
        "content": {
            "application/json": {"schema": schema},
            "application/x-www-form-urlencoded": {"schema": schema},
            "multipart/form-data": {"schema": schema},
        },
    }


@router.post(
    "/email/verify",
    responses={202: _ACCEPTED_202_RESPONSE, 429: _EMAIL_RATE_LIMITED_429_RESPONSE},
    openapi_extra={
        "parameters": [_IDEMPOTENCY_KEY_HEADER_PARAMETER],
        "requestBody": _json_or_form_request_body(
            {
                "type": "object",
                "required": ["token"],
                "properties": _LINK_TOKEN_PROPERTIES,
            }
        ),
    },
)
@_neutral_receipt_timing(PUBLIC_EMAIL_RECEIPT_SECONDS)
@log_unauthenticated_operation(
    operation_name="email_activation_verify",
    activity_type=ActivityType.USER_EMAIL_ACTIVATED,
    log_success=False,
)
async def verify_email_activation(
    request: Request,
    log_context = None,
):
    """Activate a pending email address using the token from an activation email.

    **Auth:** public; possession of the emailed token is the credential.

    **Request:** `application/json`, `application/x-www-form-urlencoded` or
    `multipart/form-data` with `token` (or `lookup_id` + `secret`). Optional
    `Idempotency-Key` header.

    **Responses:**
    - `202` — neutral body for every outcome: activated, unknown, expired, already
      used, or missing token. When activation changes the account's sign-in
      identity, all of the user's sessions and refresh tokens are revoked.
    - `429` — too many attempts for this token or client IP; `Retry-After` is set.
    """

    payload = await read_request_payload(request)
    token = token_from_request_payload(payload)
    parsed = parse_presented_token(token)
    if parsed is None:
        return generic_accepted_response()

    lookup_id, secret = parsed
    limited = _check_email_consume_rate_limit(request=request, purpose="email_activation", lookup_id=lookup_id)
    if limited is not None:
        return limited

    config = load_route_email_config()
    lookup_hash = hash_route_value(lookup_id, config)
    plan = prepare_idempotency(
        raw_key=request.headers.get("idempotency-key"),
        scope="auth.email.verify",
        user_id=None,
        recipient_hash=lookup_hash,
        body={"lookup_id": lookup_id, "secret": secret, "purpose": "email_activation"},
        config=config,
    )
    if plan.replay_response is not None:
        return plan.replay_response

    row = None
    try:
        row = db_email.consume_email_activation_token(
            lookup_id=lookup_id,
            token_hash=_token_hash_for_presented_token(
                purpose="email_activation",
                lookup_id=lookup_id,
                secret=secret,
                config=config,
            ),
            consumed_ip_hash=hash_route_value(client_ip(request), config),
            consumed_user_agent_hash=hash_route_value(user_agent(request), config),
            **email_change_notice(config),
            **idempotency_kwargs(plan),
        )
    except Exception:
        logger.warning("Email activation consume failed")

    if row and db_bool(row.get("identity_changed")) and row.get("user_id"):
        cleanup_committed_auth(str(row["user_id"]), reason="email_activation")
        _safe_log_email_activity(
            user_id=str(row["user_id"]),
            activity_type=ActivityType.USER_EMAIL_ACTIVATED,
            details={"action": "email_activated", "user_email_id": row.get("user_email_id"),
                     "notice_status": row.get("notice_status")},
            request=request,
            target_user_id=str(row["user_id"]),
        )
    elif row and str(row.get("consume_status") or "") in {"activation_conflict", "email_not_pending"}:
        # Activation did not apply (e.g. the address is already activated to another
        # account, or the email row is no longer pending). Preserve the generic 202
        # public posture but record a non-PII forensic warning so conflicts and
        # anomalies are observable instead of silently swallowed.
        logger.warning(
            "Email activation not applied: status=%s user_id=%s user_email_id=%s",
            row.get("consume_status"),
            row.get("user_id"),
            row.get("user_email_id"),
        )

    return generic_accepted_response()


@router.post(
    "/password/forgot",
    responses={**EMAIL_LINK_ERROR_RESPONSES, 202: _ACCEPTED_202_RESPONSE, 429: _EMAIL_RATE_LIMITED_429_RESPONSE},
    openapi_extra={
        "parameters": [
            _IDEMPOTENCY_KEY_HEADER_PARAMETER,
            PUBLIC_BASE_URL_HEADER_PARAMETER,
        ],
        "requestBody": _json_or_form_request_body(
            {
                "type": "object",
                "required": ["email_or_username"],
                "properties": {
                    "email_or_username": {
                        "type": "string",
                        "description": "Email address or username of the account to reset.",
                    },
                },
            }
        ),
    },
)
@_neutral_receipt_timing(PUBLIC_EMAIL_RECEIPT_SECONDS)
@log_unauthenticated_operation(
    operation_name="password_reset_request",
    activity_type=ActivityType.PASSWORD_RESET_REQUESTED,
    log_success=False,
)
async def forgot_password_link(
    request: Request,
    log_context = None,
):
    """Email a password-reset link to an account without revealing whether it exists.

    **Auth:** public.

    **Request:** `application/json`, `application/x-www-form-urlencoded` or
    `multipart/form-data` with `email_or_username`. Optional `Idempotency-Key` and `X-Public-Base-Url` headers. The
    emailed link points at `/auth/password/reset?token=…` on the public base URL, so
    the frontend must serve that page and POST the token here.
    A newly issued reset link invalidates all earlier reset links for the account,
    including links requested by an administrator.

    **Responses:**
    - `202` — neutral body whether or not a matching account exists.
    - `400` — no identifier supplied (`VAL_3002`) or no trusted email-link origin (`VAL_3001`).
    - `503` — email-link origin configuration is unavailable (`INT_7003`).
    - `429` — too many requests for this recipient or client IP; `Retry-After` is set.
    """

    payload = await read_request_payload(request)
    identifier = str(
        payload.get("email_or_username")
        or ""
    ).strip()
    if not identifier:
        raise ValidationError(
            message="email_or_username is required",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"missing_fields": ["email_or_username"]},
        )

    origin = public_base_url(request)
    config = load_route_email_config()
    recipient_hash = hash_route_value(normalize_email(identifier), config)
    limited = _check_email_send_rate_limit(
        request=request,
        purpose="password_reset",
        recipient_hash_hex_value=recipient_hash.hex() if recipient_hash else "unknown",
        user_id=None,
    )
    if limited is not None:
        return limited

    plan = prepare_idempotency(
        raw_key=request.headers.get("idempotency-key"),
        scope="auth.password.forgot",
        user_id=None,
        recipient_hash=recipient_hash,
        body={"identifier": identifier, "origin": origin, "purpose": "password_reset"},
        config=config,
    )
    if plan.replay_response is not None:
        return plan.replay_response

    generated, render_payload = make_link_token_and_payload(
        purpose="password_reset",
        config=config,
        request=request,
        recipient_email=identifier if "@" in identifier else None,
    )
    email_message_id = None
    row = None
    try:
        row = db_email.enqueue_password_reset_link(
            identifier=identifier,
            token_id=f"elt-{secrets.token_hex(16)}",
            lookup_id=generated.lookup_id,
            token_hash=generated.token_hash,
            token_fingerprint=generated.token_fingerprint,
            token_ttl_seconds=config.password_reset_token_ttl_seconds,
            email_message_id=f"em-{secrets.token_hex(16)}",
            provider=config.provider,
            provider_idempotency_key=f"password-reset-{generated.lookup_id}",
            render_payload_ciphertext=render_payload,
            created_ip_hash=hash_route_value(client_ip(request), config),
            **idempotency_kwargs(plan),
        )
        email_message_id = row.get("email_message_id") if row else None
    except Exception:
        logger.warning("Password reset enqueue failed")

    if row and row.get("user_id"):
        _safe_log_email_activity(
            user_id=str(row["user_id"]),
            activity_type=ActivityType.PASSWORD_RESET_REQUESTED,
            details={"action": "password_reset_requested", "email_message_id": email_message_id},
            request=request,
            target_user_id=str(row["user_id"]),
        )
    return generic_accepted_response()


@router.post(
    "/password/reset",
    responses={202: _ACCEPTED_202_RESPONSE, 429: _EMAIL_RATE_LIMITED_429_RESPONSE},
    openapi_extra={
        "parameters": [_IDEMPOTENCY_KEY_HEADER_PARAMETER],
        "requestBody": _json_or_form_request_body(
            {
                "type": "object",
                "required": ["new_password", "token"],
                "properties": {
                    "new_password": {
                        "type": "string",
                        "format": "password",
                        "description": "New password; must satisfy the password policy.",
                    },
                    **_LINK_TOKEN_PROPERTIES,
                },
            }
        ),
    },
)
@_neutral_receipt_timing(PUBLIC_RESET_RECEIPT_SECONDS)
@log_unauthenticated_operation(
    operation_name="password_reset_consume",
    activity_type=ActivityType.PASSWORD_RESET_CONSUMED,
    log_success=False,
)
async def reset_password_with_link(
    request: Request,
    log_context = None,
):
    """Set a new password using the token from a password-reset email.

    **Auth:** public; possession of the emailed token is the credential. Tokens from
    user-requested and admin-issued reset links are both accepted.
    Earlier links stop working when a newer link is issued or the password changes.

    **Request:** `application/json`, `application/x-www-form-urlencoded` or
    `multipart/form-data` with `new_password` and `token` (or
    `lookup_id` + `secret`). Optional `Idempotency-Key` header.

    **Responses:**
    - `202` — neutral body for every token outcome (reset, unknown, expired, already
      used, or missing). On a successful reset all of the user's sessions and refresh
      tokens are revoked; no new session is issued, so the user must log in again.
    - `400` — `new_password` missing (`VAL_3002`) or rejected by the password policy
      (`VAL_3007`); checked before the token.
    - `429` — shared password-work, token or client IP limits, or worker capacity;
      `Retry-After` is set.
    """

    payload = await read_request_payload(request)
    new_password = str(payload.get("new_password") or "")
    if not new_password:
        raise ValidationError(
            message="new_password is required",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"missing_fields": ["new_password"]},
        )
    assert_password_policy(new_password)

    token = token_from_request_payload(payload)
    parsed = parse_presented_token(token)
    if parsed is None:
        return generic_accepted_response()

    lookup_id, secret = parsed
    return await _run_public_password_work(
        request, lambda: _consume_password_reset_job(request, new_password, lookup_id, secret),
    )


def _consume_password_reset_job(request: Request, new_password: str, lookup_id: str, secret: str):
    """Keep token DB checks and Argon2 on the bounded worker's own connection."""
    limited = _check_email_consume_rate_limit(request=request, purpose="password_reset", lookup_id=lookup_id)
    if limited is not None:
        return limited

    config = load_route_email_config()
    lookup_hash = hash_route_value(lookup_id, config)
    plan = prepare_idempotency(
        raw_key=request.headers.get("idempotency-key"),
        scope="auth.password.reset",
        user_id=None,
        recipient_hash=lookup_hash,
        body={
            "lookup_id": lookup_id,
            "purpose": "password_reset",
            "secret": secret,
            "new_password": new_password,
        },
        config=config,
    )
    if plan.replay_response is not None:
        return plan.replay_response

    candidates = {
        purpose: _token_hash_for_presented_token(purpose=purpose, lookup_id=lookup_id, secret=secret, config=config)
        for purpose in ("password_reset", "admin_password_reset")
    }
    try:
        proof = db_email.validate_password_reset_token(
            lookup_id=lookup_id,
            token_hash=candidates["password_reset"],
            admin_token_hash=candidates["admin_password_reset"],
        )
    except Exception:
        logger.warning("Password reset validation failed")
        proof = None
    purpose = proof.get("purpose") if proof and db_bool(proof.get("token_valid")) else None
    if purpose not in candidates:
        return generic_accepted_response()

    new_password_hash = hash_password(new_password)
    row = None
    try:
        # Prevalidation is only an optimization. The atomic consumer rechecks
        # current token/user state under locks before changing the password.
        row = db_email.consume_password_reset_token(
            lookup_id=lookup_id, token_hash=candidates[purpose],
            new_password_hash=new_password_hash,
            consumed_ip_hash=hash_route_value(client_ip(request), config),
            consumed_user_agent_hash=hash_route_value(user_agent(request), config),
            **idempotency_kwargs(plan),
        )
    except Exception:
        logger.warning("Password reset consume failed")

    if row and db_bool(row.get("password_changed")) and row.get("user_id"):
        cleanup_committed_auth(str(row["user_id"]), reason="password_reset")
        _safe_log_email_activity(
            user_id=str(row["user_id"]),
            activity_type=ActivityType.PASSWORD_RESET_CONSUMED,
            details={"action": "password_reset_consumed"},
            request=request,
            target_user_id=str(row["user_id"]),
        )

    return generic_accepted_response()


@router.post(
    "/password/change",
    response_model=ChangePasswordResponse,
    responses={429: {"description": "Too many attempts (`INT_7005`); see the `Retry-After` header."}},
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                content_type: {
                    "schema": {
                        "type": "object",
                        "required": ["current_password", "new_password"],
                        "properties": {
                            "current_password": {"type": "string", "format": "password"},
                            "new_password": {
                                "type": "string",
                                "format": "password",
                                "description": "Must satisfy the password policy.",
                            },
                        },
                    }
                }
                for content_type in (
                    "application/json",
                    "application/x-www-form-urlencoded",
                    "multipart/form-data",
                )
            },
        }
    },
)
@log_and_handle_errors(
    operation_name="change_password",
    activity_type=None,
    log_success=False,
)
async def change_password(
        request: Request,
        credentials: HTTPAuthorizationCredentials = Depends(security),
        log_context: LogContext = None,
) -> ChangePasswordResponse:
    """Change the signed-in user's password after verifying the current one.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token`
    cookie). The current password is the step-up proof; no separate recent
    re-authentication is needed.

    **Request:** `current_password` and `new_password` as a JSON object or as form fields.

    **Responses:**
    - `200` — password changed. Every other session and refresh family of the user is
      revoked; the calling session stays valid and no new tokens are issued.
    - `400` — a field is missing (`VAL_3002`) or the new password fails the policy
      (`VAL_3007`).
    - `401` — invalid/expired access token, or wrong current password (`AUTH_1001`).
    - `429` — too many attempts for this user, session or client IP; `Retry-After` is set.
    """

    payload = await read_request_payload(request)
    missing_fields = []
    if not payload.get("current_password"):
        missing_fields.append("current_password")
    if not payload.get("new_password"):
        missing_fields.append("new_password")
    if missing_fields:
        raise ValidationError(
            message="Required fields are missing",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"missing_fields": missing_fields},
        )

    change_request = ChangePasswordRequest(
        current_password=str(payload["current_password"]),
        new_password=str(payload["new_password"]),
    )
    assert_password_policy(
        change_request.new_password,
        username=getattr(log_context, "username", None),
    )

    claims, current_access_jti, current_family_id = _decode_current_password_change_claims(credentials)
    rate_limited = _check_change_password_attempt_rate_limit(
        request=request,
        user_id=str(log_context.user_id),
        session_id=str(claims.get("session_id") or current_access_jti),
    )
    if rate_limited is not None:
        return rate_limited

    try:
        result = change_user_password(
            user_id=str(log_context.user_id),
            current_password=change_request.current_password,
            session_binding=session_binding(str(log_context.user_id), claims),
            auth_generation=claims["auth_generation"],
            new_password=change_request.new_password,
            username=getattr(log_context, "username", None),
        )
    except AuthenticationError:
        _record_change_password_failure(request=request, user_id=str(log_context.user_id))
        raise

    if not result or not result.get("password_changed"):
        raise create_invalid_current_password_error()

    require_recent_reauthentication(
        user_id=str(log_context.user_id),
        access_token=credentials.credentials,
        session_id=str(claims.get("session_id") or current_access_jti),
        operation="password_change",
        credential_proof_present=True,
    )

    revocation_summary = cleanup_committed_auth(str(log_context.user_id), reason="password_change")
    _safe_log_email_activity(
        user_id=str(log_context.user_id),
        activity_type=ActivityType.PASSWORD_CHANGED,
        details={
            "action": "password_changed",
            "sessions_revoked": getattr(revocation_summary, "sessions_revoked", 0),
            "families_revoked": getattr(revocation_summary, "families_revoked", 0),
            "sessions_preserved": getattr(revocation_summary, "sessions_preserved", 0),
        },
        request=request,
        target_user_id=str(log_context.user_id),
    )

    return ChangePasswordResponse(success=True, message="Password changed successfully")

# ---------------------------------------------------------------------------

@router.post("/login", response_model=LoginResponse, responses={429: _EMAIL_RATE_LIMITED_429_RESPONSE})
@log_unauthenticated_operation(
    operation_name="user_login",
    activity_type=ActivityType.USER_LOGIN,
    extract_username=lambda *args, **kwargs: kwargs.get('username')
)
async def login(
        response: Response,
        username: str = Form(..., description="Username or email address."),
        password: str = Form(..., description="Account password."),
        remember_me: bool = Form(False, description="Issue a longer-lived refresh token."),
        project_hash: Optional[str] = Form(
            None,
            description=(
                "Project to scope the session to. Required for every user type (omitting it "
                "returns 400). Root may target any active project; admins only assigned "
                "projects; consumers only projects reachable through their user groups."
            ),
        ),
        request: Request = None,
        log_context: UnauthenticatedLogContext = None
) -> LoginResponse:
    """Sign in with username/email and password and get a project-scoped access/refresh token pair.

    **Auth:** public.

    **Request:** form fields (`application/x-www-form-urlencoded` or
    `multipart/form-data`): `username`, `password`, `project_hash`, optional
    `remember_me`.

    **Responses:**
    - `200` — `LoginResponse` with `access_token`, `refresh_token`, user, project,
      `accessible_projects` (for later `/auth/switch-project`), `user_groups` (empty
      for root/admin) and `plan` (consumers). Also sets the HttpOnly `access_token`
      (access token, path `/`) and `refresh_token` (path `/auth`) cookies.
    - `400` — missing `username`, `password` or `project_hash`.
    - `401` — wrong username/email or password (`AUTH_1001`).
    - `403` — no access to the project, or the project is inactive/archived.
    - `404` — project not found (root and admin accounts).
    - `429` — shared password-work, client IP or identifier limits, or worker
      capacity; `Retry-After` is set.

    \f
    Billing must not be added to this identity/session response.
    """
    if not username or not password:
        raise ValidationError(
            message="Username and password are required",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"missing_fields": ["username", "password"]}
        )

    user_record = await verify_login_password(request, username, password, "user authentication")
    if isinstance(user_record, JSONResponse):
        return user_record

    _record_auth_email_login_if_applicable(user_record, username, request)

    # ------------------------------------------------------------------
    # ALL users MUST provide a project_hash
    # ------------------------------------------------------------------
    if not project_hash:
        raise ValidationError(
            message="Project identifier is required for login",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"missing_fields": ["project_hash"]}
        )

    # ------------------------------------------------------------------
    # Root users -> project-bound session (bypasses group validation)
    # ------------------------------------------------------------------
    if user_record.user_type == "root":
        target_project = handle_db_operation(
            lambda: get_project_by_hash(project_hash),
            error_context="project lookup",
            not_found_message=f"Project not found: {mask_uuid(project_hash)}",
        )
        if not target_project:
            raise NotFoundError(
                message=f"Project not found: {mask_uuid(project_hash)}",
                error_code=ErrorCode.PROJECT_NOT_FOUND,
                details={"project_hash": mask_uuid(project_hash)},
            )
        if not _project_is_auth_accessible(target_project):
            _deny_project_auth(project_hash)

        token_pair = issue_project_token_pair(
            user=user_record,
            project=target_project,
            permissions=["admin", "global_admin", "unrestricted_access"],
            groups=["root_users"],
            remember_me=remember_me,
        )
        _set_token_pair_cookies(response, token_pair)
        _record_sign_in(user_record.id)
        _mark_sign_in_project(request, target_project)

        # Even for root we still expose list of projects for UI convenience
        accessible_projects = get_user_accessible_projects(user_record.id)
        accessible_projects_info = [
            ProjectInfo(
                project_hash=p.project_hash,
                project_name=p.project_name,
                project_description=p.project_description,
            )
            for p in accessible_projects
        ]

        return LoginResponse(
            success=True,
            message="Root user login successful",
            access_token=token_pair.access_token,
            refresh_token=token_pair.refresh_token,

            token_type=token_pair.token_type,
            expires_in=token_pair.expires_in,
            refresh_expires_in=token_pair.refresh_expires_in,
            expires_at=token_pair.expires_at,
            refresh_expires_at=token_pair.refresh_expires_at,
            remember_me=token_pair.remember_me,
            user=UserInfo(
                user_hash=user_record.user_hash,
                username=user_record.username,
                email=user_record.email,
                user_type="root",
            ),
            project=ProjectInfo(
                project_hash=target_project.project_hash,
                project_name=target_project.project_name,
                project_description=target_project.project_description,
            ),
            accessible_projects=accessible_projects_info,
            user_groups=[],  # Root users bypass group validation
            user_id=user_record.id
        )

    # ------------------------------------------------------------------
    # Admin users → assigned-project authorization only
    # ------------------------------------------------------------------
    if user_record.user_type == "admin":
        target_project = handle_db_operation(
            lambda: get_project_by_hash(project_hash),
            error_context="project lookup",
            not_found_message=f"Project not found: {mask_uuid(project_hash)}",
        )
        if not target_project:
            raise NotFoundError(
                message=f"Project not found: {mask_uuid(project_hash)}",
                error_code=ErrorCode.PROJECT_NOT_FOUND,
                details={"project_hash": mask_uuid(project_hash)},
            )
        if not _project_is_auth_accessible(target_project):
            _deny_project_auth(project_hash)
        if not check_admin_multi_project_access(user_record.id, target_project.id):
            _deny_project_auth(project_hash)

        token_pair = issue_project_token_pair(
            user=user_record,
            project=target_project,
            permissions=["admin", "project_admin", "manage_users", "manage_groups", "manage_permissions"],
            groups=["project_admins"],
            group_ids=[],
            remember_me=remember_me,
        )
        _set_token_pair_cookies(response, token_pair)
        _record_sign_in(user_record.id)
        _mark_sign_in_project(request, target_project)

        return LoginResponse(
            success=True,
            message="Login successful",
            access_token=token_pair.access_token,
            refresh_token=token_pair.refresh_token,

            token_type=token_pair.token_type,
            expires_in=token_pair.expires_in,
            refresh_expires_in=token_pair.refresh_expires_in,
            expires_at=token_pair.expires_at,
            refresh_expires_at=token_pair.refresh_expires_at,
            remember_me=token_pair.remember_me,
            user=UserInfo(
                user_hash=user_record.user_hash,
                username=user_record.username,
                email=user_record.email,
                user_type=user_record.user_type,
            ),
            project=ProjectInfo(
                project_hash=target_project.project_hash,
                project_name=target_project.project_name,
                project_description=target_project.project_description,
            ),
            accessible_projects=_admin_accessible_project_infos(user_record.id),
            user_groups=[],
            user_id=user_record.id,
        )

    # ------------------------------------------------------------------
    # Consumer users → choose specific project from accessible-project union
    # ------------------------------------------------------------------
    accessible = get_user_accessible_projects(user_record.id)
    target_project = resolve_target_project(
        accessible_projects=accessible,
        requested_project_hash=project_hash,
        get_project_by_hash_fn=get_project_by_hash,
        handle_db_operation_fn=handle_db_operation,
    )
    if not _project_is_auth_accessible(target_project):
        _deny_project_auth(project_hash)

    # Build project info object for the chosen default project
    project_info = ProjectInfo(
        project_hash=target_project.project_hash,
        project_name=target_project.project_name,
        project_description=target_project.project_description,
    )

    # Map all accessible projects into API schema
    accessible_projects_info = [
        ProjectInfo(
            project_hash=p.project_hash,
            project_name=p.project_name,
            project_description=p.project_description,
        )
        for p in accessible
    ]

    # Get user groups for response (groups-of-groups architecture)
    user_groups = get_user_groups_for_user(user_record.id)
    user_groups_info = [
        UserGroupInfo(
            group_hash=g.group_hash,
            group_name=g.group_name,
            description=getattr(g, 'group_description', None),
        )
        for g in user_groups
    ]
    user_group_names = [g.group_name for g in user_groups]
    user_group_ids = [str(g.id) for g in user_groups]
    session_groups = user_group_names
    session_group_ids = user_group_ids
    session_permissions = []

    token_pair = issue_project_token_pair(
        user=user_record,
        project=target_project,
        permissions=session_permissions,
        groups=session_groups,
        group_ids=session_group_ids,
        remember_me=remember_me,
    )
    _set_token_pair_cookies(response, token_pair)
    _record_sign_in(user_record.id)
    _mark_sign_in_project(request, target_project)

    from src.Util.session_plan import resolve_session_plan
    login_plan = resolve_session_plan(user_record.id, target_project.id)

    return LoginResponse(
        success=True,
        message="Login successful",
        access_token=token_pair.access_token,
        refresh_token=token_pair.refresh_token,

        token_type=token_pair.token_type,
        expires_in=token_pair.expires_in,
        refresh_expires_in=token_pair.refresh_expires_in,
        expires_at=token_pair.expires_at,
        refresh_expires_at=token_pair.refresh_expires_at,
        remember_me=token_pair.remember_me,
        user=UserInfo(
            user_hash=user_record.user_hash,
            username=user_record.username,
            email=user_record.email,
            user_type=user_record.user_type,
        ),
        project=project_info,
        accessible_projects=accessible_projects_info,
        user_groups=user_groups_info,
        plan=login_plan,
        user_id=user_record.id
    )


@router.post("/platform/login", response_model=LoginResponse, responses={429: _EMAIL_RATE_LIMITED_429_RESPONSE})
@log_unauthenticated_operation(
    operation_name="platform_user_login",
    activity_type=ActivityType.USER_LOGIN,
    extract_username=lambda *args, **kwargs: kwargs.get('username')
)
async def platform_login(
        response: Response,
        username: str = Form(..., description="Username or email address of a root or admin account."),
        password: str = Form(..., description="Account password."),
        remember_me: bool = Form(False, description="Issue a longer-lived refresh token."),
        request: Request = None,
        log_context: UnauthenticatedLogContext = None
) -> LoginResponse:
    """Sign in a root or admin user with a platform-scoped (no project) token pair for dashboard use.

    **Auth:** public; only root and admin accounts can complete it.

    **Request:** form fields (`application/x-www-form-urlencoded` or
    `multipart/form-data`): `username`, `password`, optional `remember_me`.

    **Responses:**
    - `200` — `LoginResponse` with tokens; `project` is null and `accessible_projects`
      and `user_groups` are empty. Sets the `access_token` and `refresh_token` cookies.
    - `400` — missing `username` or `password`.
    - `401` — wrong username/email or password (`AUTH_1001`).
    - `403` — the account is a consumer (`AUTHZ_2002`).
    - `429` — shared password-work, client IP or identifier limits, or worker
      capacity; `Retry-After` is set.
    """
    if not username or not password:
        raise ValidationError(
            message="Username and password are required",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"missing_fields": ["username", "password"]}
        )

    user_record = await verify_login_password(request, username, password, "platform user authentication")
    if isinstance(user_record, JSONResponse):
        return user_record

    _record_auth_email_login_if_applicable(user_record, username, request)

    if user_record.user_type not in {"root", "admin"}:
        raise AuthorizationError(
            message="Platform login is restricted to root and admin users",
            error_code=ErrorCode.INSUFFICIENT_PERMISSIONS,
            details={"allowed_user_types": ["root", "admin"]}
        )

    if user_record.user_type == "root":
        permissions = ["admin", "global_admin", "manage_users", "manage_roles", "unrestricted_access"]
        groups = ["platform_root_users"]
    else:
        permissions = ["admin", "project_admin", "manage_users", "manage_roles", "manage_permissions"]
        groups = ["platform_admins"]

    token_pair = issue_platform_token_pair(
        user=user_record,
        permissions=permissions,
        groups=groups,
        remember_me=remember_me,
    )
    _set_token_pair_cookies(response, token_pair)
    _record_sign_in(user_record.id)

    return LoginResponse(
        success=True,
        message="Platform login successful",
        access_token=token_pair.access_token,
        refresh_token=token_pair.refresh_token,

        token_type=token_pair.token_type,
        expires_in=token_pair.expires_in,
        refresh_expires_in=token_pair.refresh_expires_in,
        expires_at=token_pair.expires_at,
        refresh_expires_at=token_pair.refresh_expires_at,
        remember_me=token_pair.remember_me,
        user=UserInfo(
            user_hash=user_record.user_hash,
            username=user_record.username,
            email=user_record.email,
            user_type=user_record.user_type,
        ),
        project=None,
        accessible_projects=[],
        user_groups=[],
        user_id=user_record.id,
    )


@router.post("/register", response_model=RegisterResponse, responses={429: _EMAIL_RATE_LIMITED_429_RESPONSE})
@log_unauthenticated_operation(
    operation_name="user_registration",
    # trg_after_user_insert writes the user_registration row for every new account; a row
    # here was a second one. Refused registrations stay in the API audit log.
    activity_type=None,
    log_success=False,
    extract_username=lambda *args, **kwargs: kwargs.get('username')
)
async def register(
        response: Response,
        username: str = Form(..., description="Desired username; must not match any existing username or email."),
        password: str = Form(..., description="Password; must satisfy the password policy."),
        user_group_hash: str = Form(..., description="User group the new consumer account joins."),
        request: Request = None,
        log_context: UnauthenticatedLogContext = None
) -> RegisterResponse:
    """Create a consumer account in a user group and sign it in to that group's first project.

    **Auth:** public; anyone who knows a `user_group_hash` can register into that group.

    **Request:** form fields (`application/x-www-form-urlencoded` or
    `multipart/form-data`): `username`, `password`, `user_group_hash`. Add email
    addresses after registration through `POST /users/me/emails`.

    **Responses:**
    - `200` — `RegisterResponse`. The account is always a consumer. When the group
      reaches an active project, the session is scoped to the first one (by name), the
      token fields are filled and the `access_token`/`refresh_token` cookies are set;
      otherwise the token fields are null and no cookies are set.
    - `400` — missing field, or password rejected by the policy (`VAL_3007`).
    - `404` — user group not found (`NF_4003`).
    - `409` — username (`CONF_5001`) already in use.
    - `429` — shared password-work or client IP limits, or worker capacity;
      `Retry-After` is set.
    """
    if not username or not password or not user_group_hash:
        missing_fields = []
        if not username: missing_fields.append("username")
        if not password: missing_fields.append("password")
        if not user_group_hash: missing_fields.append("user_group_hash")
        
        raise ValidationError(
            message="Required fields are missing",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"missing_fields": missing_fields}
        )

    if request is not None and "email" in await read_request_payload(request):
        raise ValidationError(
            message="Add email addresses through /users/me/emails after registration",
            error_code=ErrorCode.INVALID_INPUT,
            details={"field": "email"},
        )

    assert_password_policy(password, username=username)

    register_result = await _run_public_password_work(
        request, lambda: _register_password_job(username, password, user_group_hash),
    )
    if isinstance(register_result, JSONResponse):
        return register_result

    token_pair = _registration_token_pair(register_result)
    if token_pair is not None:
        _set_token_pair_cookies(response, token_pair)

    user_info = UserInfo(
        user_hash=register_result.user_hash,
        username=getattr(register_result, 'username') or username,
        email=None,
        user_type=getattr(register_result, 'user_type', 'consumer')
    )

    project_info = None
    if register_result.project_hash:
        project_info = ProjectInfo(
            project_hash=register_result.project_hash,
            project_name=register_result.project_name
        )

    return RegisterResponse(
        success=True,
        message="User registered successfully",
        access_token=token_pair.access_token if token_pair else None,
        refresh_token=token_pair.refresh_token if token_pair else None,
        token_type=token_pair.token_type if token_pair else "Bearer",
        expires_in=token_pair.expires_in if token_pair else None,
        refresh_expires_in=token_pair.refresh_expires_in if token_pair else None,
        expires_at=token_pair.expires_at if token_pair else None,
        refresh_expires_at=token_pair.refresh_expires_at if token_pair else None,
        remember_me=token_pair.remember_me if token_pair else False,
        user=user_info,
        project=project_info,
        user_id=getattr(register_result, 'user_id', None)
    )


def _register_password_job(username: str, password: str, user_group_hash: str):
    # Check if username/email is available
    username_available = handle_db_operation(
        lambda: check_username_email_available(username),
        error_context="username availability check"
    )
    if not username_available:
        raise ConflictError(
            message="Username already exists",
            error_code=ErrorCode.USERNAME_EXISTS,
            details={"username": username}
        )
    
    # Validate user group exists before registration
    user_group = handle_db_operation(
        lambda: get_user_group_by_hash(user_group_hash),
        error_context="user group lookup"
    )
    if not user_group:
        raise NotFoundError(
            message="User group not found",
            error_code=ErrorCode.GROUP_NOT_FOUND,
            details={"user_group_hash": mask_uuid(user_group_hash)}
        )
    
    # Register user with group assignment
    register_result = handle_db_operation(
        lambda: enhanced_register(username, password, user_group_hash),
        error_context="user registration"
    )
    
    if not register_result:
        from src.Util.error_handler import InternalError
        raise InternalError(
            message="User creation failed during registration",
            error_code=ErrorCode.INTERNAL_ERROR,
            details={
                "operation": "user_registration",
                "user_group": user_group.group_name,
                "hint": "User record creation failed. This may indicate a database constraint violation."
            }
        )

    return register_result


@router.get("/validate", response_model=ValidateSessionResponse)
@log_and_handle_errors(
    operation_name="validate_session",
    activity_type=None,  # Read-only session check: it writes no activity row.
    log_success=False
)
async def validate_user_session(
        credentials: HTTPAuthorizationCredentials = Depends(security),
        include_recent_auth: bool = False,
        request: Request = None,
        log_context: LogContext = None,
        response: Response = None,
        background_tasks: BackgroundTasks = None,
) -> ValidateSessionResponse:
    """Check the caller's access token and return its user, project and session context.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token`
    cookie). API keys are not accepted here; use `POST /auth/validate-api-key`.

    Set `include_recent_auth=true` to also check this session's current sign-in or
    reauthentication proof. The optional `session.recent_auth` boolean never renews it.

    **Responses:**
    - `200` — `ValidateSessionResponse`: user (without email), project (null for
      platform-scoped sessions), `user_groups` (group names), session expiry data and
      `plan` (may be null). Adds an `X-Auth-Process-Time` header (milliseconds).
    - `401` — missing, malformed, expired or revoked access token, or inactive user.
    """
    _t_start = time.monotonic()
    access_token = credentials.credentials

    try:
        if not isinstance(access_token, str) or access_token.count(".") != 2:
            raise AuthenticationError(
                message="Invalid access token",
                error_code=ErrorCode.SESSION_EXPIRED,
                details={"hint": "Please log in again with a valid access token"}
            )

        try:
            login_data = validate_enhanced_session(access_token)
        except HTTPException as exc:
            raise AuthenticationError(
                message=str(exc.detail),
                error_code=ErrorCode.SESSION_EXPIRED,
                details={"hint": "Please log in again"}
            )

        if not login_data:
            raise AuthenticationError(
                message="Invalid or expired session",
                error_code=ErrorCode.SESSION_EXPIRED,
                details={"hint": "Please log in again"}
            )

        user_info = UserInfo(
            user_hash=login_data.user_hash,
            username=login_data.username or login_data.user_hash,
            user_type=login_data.user_type or "consumer",
        )

        if login_data.project_hash:
            project_info = ProjectInfo(
                project_hash=login_data.project_hash,
                project_name=login_data.project_name or "",
            )
        else:
            project_info = None

        user_group_names = list(login_data.groups or [])
        access_claims = JWTTokenHandler.decode_access_token(access_token)
        refresh_family = _get_refresh_family(str(access_claims["family_id"])) or {}
        access_expires_at = datetime.fromtimestamp(
            int(access_claims["exp"]),
            timezone.utc,
        ).isoformat()

        proof = {}
        if (user_info.user_type == "root" and request is not None
                and getattr(request.app.state, "email_grants_ready", False) is True):
            proof["email_grant_contract"] = db_email.EMAIL_GRANT_CONTRACT
        if include_recent_auth:
            try:
                proof["recent_auth"] = require_recent_reauthentication(
                    user_id=str(login_data.user_id), access_token=access_token, operation="session_validation",
                )
            except AuthenticationError:
                proof["recent_auth"] = False

        duration_ms = (time.monotonic() - _t_start) * 1000
        if response is not None:
            response.headers["X-Auth-Process-Time"] = f"{duration_ms:.3f}"
        return ValidateSessionResponse(
            success=True,
            valid=True,
            user=user_info,
            project=project_info,
            session={
                **proof,
                "created_at": None,
                "scope": login_data.scope or "project",
                "expires_at": access_expires_at,
                "refresh_expires_at": refresh_family.get("absolute_expires_at") or refresh_family.get("expires_at"),
                "remember_me": bool(refresh_family.get("remember_me", False)),
            },
            user_groups=user_group_names,
            plan=login_data.plan,
        )
    except Exception:
        duration_ms = (time.monotonic() - _t_start) * 1000
        if response is not None:
            response.headers["X-Auth-Process-Time"] = f"{duration_ms:.3f}"
        raise


@router.post(
    "/validate-api-key",
    response_model=ValidateApiKeyResponse,
    openapi_extra={"security": [{"ProjectApiKey": []}]},
)
async def validate_user_api_key(
        request: Request,
        response: Response = None,
) -> ValidateApiKeyResponse:
    """Check a user API key sent in `X-API-Key` and return its owner, project, key IDs and permissions.

    **Auth:** API key in `X-API-Key` (`sk_{public_id}.{secret}`). Do not also send an
    `Authorization` header.

    **Request:** no body; the key is read from the header.

    **Responses:**
    - `200` — `ValidateApiKeyResponse` with `auth_method: "api_key"`, the owner, the
      key's project, key `key_id`/`public_id`, groups, permissions and `plan` (consumer
      owners). Never echoes the key or its secret. Adds `X-Auth-Process-Time`.
    - `400` — both `Authorization` and `X-API-Key` were sent (`ambiguous_credentials`).
    - `401` — key missing, malformed, unknown, revoked or expired, or owner inactive.
    - `403` — the key owner no longer has access to the key's project.

    \f
    Kept separate from GET /auth/validate so that route's contract stays
    access-token-only.
    """
    _t_start = time.monotonic()
    api_key = request.headers.get("X-API-Key")
    authorization = request.headers.get("Authorization")

    if authorization and api_key:
        logger.warning(
            "api_key_validate_rejected",
            extra={"event": "api_key_validate_rejected", "reason": "ambiguous_credentials"},
        )
        raise HTTPException(status_code=400, detail="ambiguous_credentials")

    try:
        context = await validate_api_key_context(api_key)
    finally:
        duration_ms = (time.monotonic() - _t_start) * 1000
        if response is not None:
            response.headers["X-Auth-Process-Time"] = f"{duration_ms:.3f}"

    if context.get("auth_method") != "api_key":
        raise HTTPException(status_code=500, detail="Invalid API-key validation context")

    request.state.audit_api_key_actor = context
    user_hash = context.get("user_hash")
    if not user_hash:
        raise HTTPException(status_code=500, detail="API-key validation context missing user_hash")

    project_hash = context.get("project_hash")
    user_groups = list(context.get("groups") or [])
    permissions = list(context.get("permissions") or [])
    key_public_id = context.get("key_public_id")
    key_id = context.get("key_id")

    logger.info(
        "api_key_validate_resolved",
        extra={
            "event": "api_key_validate_resolved",
            "auth_method": "api_key",
            "user_prefix": str(user_hash)[:12],
            "project_prefix": str(project_hash)[:12] if project_hash else None,
            "key_public_id_prefix": str(key_public_id)[:8] if key_public_id else None,
        },
    )

    api_key_plan = None
    if context.get("user_id") and context.get("project_id") and (context.get("user_type") or "consumer") == "consumer":
        from src.Util.session_plan import resolve_session_plan
        api_key_plan = resolve_session_plan(context.get("user_id"), context.get("project_id"))

    return ValidateApiKeyResponse(
        success=True,
        valid=True,
        auth_method="api_key",
        user=UserInfo(
            user_hash=user_hash,
            username=context.get("username") or user_hash,
            email=context.get("email"),
            user_type=context.get("user_type") or "consumer",
        ),
        project=ProjectInfo(
            project_hash=project_hash or "",
            project_name=context.get("project_name") or "",
        ) if project_hash else None,
        api_key=ApiKeyInfo(
            key_id=str(key_id) if key_id is not None else None,
            public_id=str(key_public_id) if key_public_id is not None else None,
        ),
        user_groups=user_groups,
        permissions=permissions,
        plan=api_key_plan,
    )


def _live_refresh_family(family_id: str) -> Optional[dict]:
    """The refresh family record, if its session is still live. Read before logout revokes it."""
    try:
        family = _get_refresh_family(family_id)
    except Exception:
        logger.debug("Refresh family read for the logout activity row failed", exc_info=True)
        return None
    return family if isinstance(family, dict) and family.get("status") == "active" else None


def _record_logout(request: Optional[Request], family: dict) -> None:
    """Write user_logout for a logout that ended a live session.

    The route runs with require_auth=False, so its decorator has no user and cannot write
    the row. The family record names the user and, for a project session, the project the
    sign-in already checked access to; the row is attributed to it like the sign-in row.
    """
    user_id = family.get("user_id")
    if not user_id:
        return
    project_id = family.get("project_id") or None
    try:
        from src.Util.activity_logger import ActivityLogger

        ActivityLogger.log_activity(
            user_id=str(user_id),
            activity_type=ActivityType.USER_LOGOUT.value,
            details={"operation": "user_logout", "success": True},
            project_id=project_id,
            affected_project_id=project_id,
            ip_address=client_ip(request),
            user_agent=user_agent(request),
        )
    except Exception:
        logger.debug("Logout activity log failed", exc_info=True)


@router.post("/logout", response_model=LogoutResponse)
@log_and_handle_errors(
    operation_name="user_logout",
    # With require_auth=False the decorator never has a user, so it could not write this
    # row. The handler writes user_logout itself (_record_logout).
    activity_type=None,
    log_success=True,
    require_auth=False,  # The handler verifies the signed access token, allowing expiry only for revocation.
)
async def logout(
        response: Response,
        request: Request,
        credentials: HTTPAuthorizationCredentials = Depends(security),
        log_context: LogContext = None
) -> LogoutResponse:
    """Revoke the signed access token's refresh family and clear auth cookies.

    Expired access tokens are accepted exclusively for revocation. Signature,
    access-token type and lifecycle claims remain mandatory. Repeating logout
    for the same authentic token is idempotent; no session or role is granted.
    Missing, forged or refresh tokens return `401`.

    \f
    A logout that ends a live session writes one `user_logout` activity row; a repeated
    logout, or one whose session already ended, writes none.
    """
    access_token = credentials.credentials

    try:
        # Logout is destructive, not authorizing. An access token whose window
        # has closed is still proof of which family to revoke, so an idle tab
        # can log itself out instead of leaving the family alive for the rest
        # of its refresh TTL. Signature/type/claims are still enforced.
        claims = JWTTokenHandler.decode_access_token_allow_expired(access_token)
        family_id = str(claims["family_id"])
        live_family = _live_refresh_family(family_id)
        revoke_refresh_family(family_id, reason="logout")
    except HTTPException as exc:
        raise AuthenticationError(
            message=str(exc.detail),
            error_code=ErrorCode.SESSION_EXPIRED,
        )

    if live_family is not None:
        _record_logout(request, live_family)

    # Clear access and refresh cookies with matching security attributes.
    response.delete_cookie(key=COOKIE_NAME, path="/", httponly=True, secure=True, samesite="strict")
    response.delete_cookie(key="refresh_token", path="/auth", httponly=True, secure=True, samesite="strict")
    return LogoutResponse(success=True, message="Logged out successfully")


@router.post("/refresh", response_model=LoginResponse)
@log_and_handle_errors(
    operation_name="refresh_token",
    # No access token, so no user context to write an activity row with. The API audit log
    # keeps failed refreshes (a 401 under /auth/ is a security event).
    activity_type=None,
    log_success=False
)
async def refresh_token(
        response: Response,
        request: Request,
        refresh_token_value: Optional[str] = Form(
            None,
            alias="refresh_token",
            description=(
                "Refresh token; the form field name is `refresh_token`. Optional when the "
                "`refresh_token` cookie is sent; if both are sent they must be identical."
            ),
        ),
        log_context: LogContext = None
) -> LoginResponse:
    """Rotate a refresh token into a new access/refresh token pair with the same user and scope.

    **Auth:** refresh token only — the HttpOnly `refresh_token` cookie (path `/auth`)
    and/or the `refresh_token` form field. `Authorization` headers are ignored, so an
    access token cannot refresh itself.

    **Request:** optional form field `refresh_token` (`application/x-www-form-urlencoded`
    or `multipart/form-data`); JSON bodies are not read.

    **Responses:**
    - `200` — `LoginResponse` for the same project (or platform) scope with fresh
      tokens; new `access_token`/`refresh_token` cookies are set. The presented refresh
      token is single-use.
    - `401` — refresh token missing (`AUTH_1014`), invalid (`AUTH_1013`), expired
      (`AUTH_1019`), cookie/field mismatch (`AUTH_1016`), family revoked (`AUTH_1017`),
      user/project context inactive (`AUTH_1020`), an already-rotated token replayed
      within the grace window (`AUTH_1022`, retry with the current token), or reused
      after it (`AUTH_1015`, which also revokes the whole family).
    """
    try:
        presented_refresh_token = extract_refresh_token_from_request(request, refresh_token_value)
        rotation = rotate_refresh_family(
            presented_refresh_token,
            get_user_by_hash_fn=get_user_by_hash,
            get_project_by_hash_fn=get_project_by_hash,
            get_user_groups_in_project_by_hash_fn=_route_refresh_groups,
            get_user_accessible_projects_fn=get_user_accessible_projects,
        )
    except HTTPException as exc:
        raise AuthenticationError(
            message=str(exc.detail),
            error_code=_refresh_error_code_from_http_exception(exc),
        )
    _set_token_pair_cookies(response, rotation.token_pair)
    return _login_response_from_rotation(rotation)


@router.post("/switch-project", response_model=SwitchProjectResponse)
@log_and_handle_errors(
    operation_name="switch_project",
    # A refused switch is logged as project_switch_failed. The row has no affected project:
    # a switch spans two projects, so only root reads it.
    activity_type=ActivityType.PROJECT_SWITCHED,
    log_success=True
)
async def switch_project(
        response: Response,
        request: Request,
        project_hash: str = Form(..., description="Project to move the session to."),
        refresh_token_value: Optional[str] = Form(
            None,
            alias="refresh_token",
            description=(
                "Refresh token of the current session; the form field name is `refresh_token`. "
                "Optional when the `refresh_token` cookie is sent; if both are sent they must "
                "be identical."
            ),
        ),
        credentials: HTTPAuthorizationCredentials = Depends(security),
        log_context: LogContext = None
) -> SwitchProjectResponse:
    """Move the current session to another project by rotating it into a new project-scoped token pair.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or the `access_token`
    cookie) plus the refresh token of the same session (`refresh_token` cookie or form
    field). Requires recent authentication: the session's sign-in, or a provider reauth
    (`/auth/oauth/{connection}/reauth/start`) of this session, within the
    recent-reauthentication window. Refreshing or switching projects keeps the original
    sign-in time, so it never renews this proof.
    Root may switch to any active project, admins to assigned projects, consumers to
    projects reachable through their user groups.

    **Request:** form fields (`application/x-www-form-urlencoded` or
    `multipart/form-data`): `project_hash`, optional `refresh_token`.

    **Responses:**
    - `200` — `SwitchProjectResponse` with the new tokens; new `access_token` and
      `refresh_token` cookies are set.
    - `401` — invalid access token, no recent authentication (`AUTH_1008`), or a
      missing, mismatched or already-rotated refresh token.
    - `403` — no access to the project, or the project is inactive/archived.
    - `404` — project not found.
    """
    access_token = credentials.credentials
    try:
        access_claims = JWTTokenHandler.decode_access_token(access_token)
        current_session = validate_access_session(
            access_token,
            get_user_by_hash_fn=get_user_by_hash,
            get_project_by_hash_fn=get_project_by_hash,
            get_user_groups_in_project_by_hash_fn=_route_refresh_groups,
            get_user_accessible_projects_fn=get_user_accessible_projects,
        )
    except HTTPException as exc:
        raise AuthenticationError(
            message=str(exc.detail),
            error_code=ErrorCode.SESSION_INVALID
        )

    require_recent_reauthentication(
        user_id=str(current_session.user_id),
        access_token=access_token,
        session_id=str(access_claims.get("session_id") or access_claims.get("jti") or ""),
        operation="switch_project",
    )

    # Validate desired project exists & user has access
    new_project = get_project_by_hash(project_hash)
    if not new_project:
        raise NotFoundError(
            message=f"Project not found: {mask_uuid(project_hash)}",
            error_code=ErrorCode.PROJECT_NOT_FOUND
        )
    if not _project_is_auth_accessible(new_project):
        _deny_project_auth(project_hash)

    current_user_type = getattr(current_session, "user_type", "consumer") or "consumer"
    if current_user_type == "admin":
        if not check_admin_multi_project_access(current_session.user_id, new_project.id):
            _deny_project_auth(project_hash)
    elif current_user_type != "root":
        accessible = get_user_accessible_projects(current_session.user_id)
        if not any(p.project_hash == project_hash for p in accessible):
            _deny_project_auth(project_hash)

    try:
        presented_refresh_token = extract_refresh_token_from_request(request, refresh_token_value)
        refresh_claims = JWTTokenHandler.decode_refresh_token(presented_refresh_token)
        if str(refresh_claims.get("family_id")) != str(access_claims.get("family_id")):
            raise HTTPException(status_code=401, detail="Refresh token does not match access token family")

        rotation = rotate_refresh_family(
            presented_refresh_token,
            target_project=new_project,
            get_user_by_hash_fn=get_user_by_hash,
            get_project_by_hash_fn=get_project_by_hash,
            check_admin_project_access_fn=check_admin_multi_project_access,
            get_user_groups_in_project_by_hash_fn=lambda user_id, _project_hash: get_user_groups_in_project(user_id, new_project.id),
            get_user_accessible_projects_fn=get_user_accessible_projects,
        )
    except HTTPException as exc:
        raise AuthenticationError(
            message=str(exc.detail),
            error_code=_refresh_error_code_from_http_exception(exc),
        )

    _set_token_pair_cookies(response, rotation.token_pair)

    project_info = ProjectInfo(
        project_hash=new_project.project_hash,
        project_name=new_project.project_name,
        project_description=new_project.project_description,
    )

    user_group_names = list(rotation.login_data.groups or [])

    return SwitchProjectResponse(
        success=True,
        message=f"Successfully switched to project: {new_project.project_name}",
        access_token=rotation.token_pair.access_token,
        refresh_token=rotation.token_pair.refresh_token,

        token_type=rotation.token_pair.token_type,
        expires_in=rotation.token_pair.expires_in,
        refresh_expires_in=rotation.token_pair.refresh_expires_in,
        expires_at=rotation.token_pair.expires_at,
        refresh_expires_at=rotation.token_pair.refresh_expires_at,
        remember_me=rotation.token_pair.remember_me,
        project=project_info,
        user_groups=user_group_names,
    )


@router.post("/check-availability", response_model=CheckAvailabilityResponse)
async def check_availability(
        username: Optional[str] = Form(None, description="Username to check."),
        email: Optional[str] = Form(None, description="Email address to check.")
) -> CheckAvailabilityResponse:
    """Report whether a username and/or email address is still unused by any account.

    **Auth:** public.

    **Request:** form fields (`application/x-www-form-urlencoded` or
    `multipart/form-data`): `username` and/or `email` (at least one).

    **Responses:**
    - `200` — `username_available` / `email_available`; a field is null when it was not
      sent.
    - `400` — neither `username` nor `email` was sent (`VAL_3002`).
    """
    check_username = username
    check_email = email

    if not check_username and not check_email:
        raise ValidationError(
            message="Username or email required",
            error_code=ErrorCode.MISSING_REQUIRED_FIELD,
            details={"required_fields": ["username", "email"]}
        )

    username_available = None
    email_available = None

    if check_username:
        username_available = handle_db_operation(
            lambda: check_username_email_available(check_username),
            error_context="username availability check"
        )

    if check_email:
        email_available = handle_db_operation(
            lambda: check_username_email_available(check_email),
            error_context="email availability check"
        )

    return CheckAvailabilityResponse(
        success=True,
        username_available=username_available,
        email_available=email_available
    )
