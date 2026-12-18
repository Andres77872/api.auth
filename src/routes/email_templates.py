"""ROOT-only admin API for DB-managed transactional email templates.

Endpoints (prefix ``/admin/email-templates``):
- ``GET    ""``                      list every transactional code + active source/version
- ``POST   ""``                      create a dynamic internal template + version 1
- ``POST   /preview-new``            render a new dynamic template without saving
- ``GET    /{code}``                 active subject/html/text + allowlist + version history
- ``PUT    /{code}``                 validate + sanitize-check, save a new active version
- ``DELETE /{code}``                 disable without deleting catalog/version history
- ``POST   /{code}/preview``         render a draft (or the active version) with sample data
- ``POST   /{code}/send-test``       send a rendered test to the ROOT user's OWN verified email
- ``POST   /{code}/rollback``        re-activate a prior version

Security posture:
- ROOT only (``is_root_user``); editing security-email content is high impact.
- Drafts pass :func:`validate_template_draft` (placeholder allowlist, required-var
  presence, HTML safety, render smoke test) before they can be saved/previewed/sent.
- Rendering always funnels through ``render_template_parts`` so preview/send-test
  match the worker's real output exactly; variables are fixed server-side
  ``sample_variables`` (admins never inject variable values).
- ``send-test`` cannot target an arbitrary recipient: it is locked to the ROOT
  user's own verified address, rate-limited, and fails closed if the provider is
  not ready. Audit entries redact the recipient.
"""

from __future__ import annotations

import logging
import re
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from typing import Annotated, Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Path
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field

from src.Util.security import HTTPBearerOrCookie
from src.Util.activity_logger import ActivityLogger, ActivityType
from src.Util.db import is_root_user
from src.Util.db import db_email, db_email_templates
from src.Util.db.db_email import list_user_emails
from src.Util.decorators import log_and_handle_errors
from src.Util.email.action_contract import editor_rules
from src.Util.email.config import load_email_config, validate_email_readiness
from src.Util.email.fake_provider import FakeEmailProvider
from src.Util.email.mailpit import MailpitProvider
from src.Util.email.provider import EmailProvider, EmailProviderError, EmailSendRequest
from src.Util.email.rate_limit import EmailRateLimiter, RateLimitExceeded
from src.Util.email.route_support import hash_route_value
from src.Util.email.security import delivery_blocked, sanitize_email_log_value, single_recipient
from src.Util.email.templates import (
    DYNAMIC_TEMPLATE_PURPOSES,
    EmailTemplateDisabled,
    EmailTemplateError,
    EmailTemplateLookupError,
    TEMPLATES,
    TRANSACTIONAL_TEMPLATE_CODES,
    TransactionalEmailTemplate,
    allowed_variables,
    load_template_controls,
    render_template_parts,
    resolve_template,
    sample_variables,
)
from src.Util.email.template_validation import TemplateValidationError, validate_template_draft
from src.Util.error_handler import AuthorizationError, ErrorCode, NotFoundError, ValidationError
from src.Util.log_context_models import LogContext

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/email-templates", tags=["Admin - Email Templates"])
security = HTTPBearerOrCookie()

# Cap on test sends per ROOT user (reuses the shared email rate-limiter buckets).
_SEND_TEST_PURPOSE = "email_template_test"
_TEMPLATE_CODE_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$")
_VARIABLE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TEMPLATE_CODE_DESCRIPTION = (
    "Template code, built-in (for example `email_activation`) or dynamic; matched case-insensitively."
)


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------
class TemplateDraft(BaseModel):
    model_config = {"extra": "forbid"}
    subject_template: str = Field(
        description="Single-line subject (max 255 chars); `$name` / `${name}` placeholders from the allowlist only.",
    )
    html_template: str = Field(
        description=(
            "HTML body (max 65,535 bytes as UTF-8). Only an email-safe tag allowlist is accepted: no scripts, "
            "forms, embeds, `on*` handlers, or URL schemes other than http, https and mailto."
        ),
    )
    text_template: str = Field(description="Plain-text body (max 40,000 chars and 65,535 bytes as UTF-8).")


class TemplateUpdate(TemplateDraft):
    expected_revision: Optional[int] = Field(default=None, ge=1, strict=True)


class TemplateCreateRequest(TemplateDraft):
    template_code: str = Field(
        min_length=1,
        max_length=100,
        description="New lowercase snake_case code; must not collide with a built-in template code.",
    )
    purpose: str = Field(
        min_length=1,
        max_length=64,
        description="`delivery_operation` or `security_notification` (the only purposes allowed for dynamic templates).",
    )
    allowed_variables: list[str] = Field(
        default_factory=list,
        description="Placeholder names the template may use (identifier syntax, de-duplicated).",
    )
    required_variables: list[str] = Field(
        default_factory=list,
        description="Subset of `allowed_variables` that every version must reference.",
    )


class TemplatePreviewRequest(BaseModel):
    model_config = {"extra": "forbid"}
    expected_revision: Optional[int] = Field(default=None, ge=1, strict=True)
    subject_template: Optional[str] = Field(
        default=None,
        description="Draft subject. If any draft field is sent, all three are validated as a complete draft.",
    )
    html_template: Optional[str] = Field(default=None, description="Draft HTML body.")
    text_template: Optional[str] = Field(default=None, description="Draft plain-text body.")


class TemplateRollbackRequest(BaseModel):
    version: int = Field(description="Existing version number of this template to re-activate.")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _require_root(log_context: LogContext) -> None:
    if not is_root_user(log_context.user_id):
        raise AuthorizationError(
            message="ROOT access required to manage email templates",
            error_code=ErrorCode.ACCESS_DENIED,
        )


def _require_known_code(template_code: str) -> str:
    code = str(template_code or "").strip().lower()
    if not code:
        raise NotFoundError(
            message=f"Unknown email template: {sanitize_email_log_value(template_code)}",
            error_code=ErrorCode.RESOURCE_NOT_FOUND,
        )
    return code


def _template_state_unavailable() -> ValidationError:
    return ValidationError(
        message="Email template state is unavailable",
        error_code=ErrorCode.INVALID_INPUT,
    )


def _load_template(code: str, *, allow_disabled: bool = True, **control: Any) -> TransactionalEmailTemplate:
    """``control`` may carry the code's preloaded catalog row (see ``load_template_controls``)."""
    try:
        return resolve_template(
            code,
            allow_disabled=allow_disabled,
            **control,
        )
    except EmailTemplateDisabled as exc:
        raise ValidationError(
            message="Email template is disabled",
            error_code=ErrorCode.INVALID_INPUT,
        ) from exc
    except EmailTemplateLookupError as exc:
        raise _template_state_unavailable() from exc
    except Exception as exc:
        raise NotFoundError(
            message=f"Unknown email template: {sanitize_email_log_value(code)}",
            error_code=ErrorCode.RESOURCE_NOT_FOUND,
        ) from exc


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        return value.isoformat().replace("+00:00", "Z")
    return str(value)


def _audit(log_context: LogContext, action: str, details: Dict[str, Any]) -> None:
    try:
        ActivityLogger.log_activity(
            user_id=log_context.user_id,
            activity_type=ActivityType.ADMIN_ACTION.value,
            details={"action": action, **details},
            ip_address=getattr(log_context, "ip_address", None),
            user_agent=getattr(log_context, "user_agent", None),
        )
    except Exception:  # pragma: no cover - audit must never break the request
        logger.debug("email template audit log failed", exc_info=True)


def _provider_from_config(config) -> EmailProvider:
    if config.provider == "mailpit":
        return MailpitProvider.from_config(config)
    if config.provider == "fake" and config.explicit_test_runtime:
        return FakeEmailProvider()
    raise ValidationError(message="Invalid email provider", error_code=ErrorCode.INVALID_INPUT)


def _summary(code: str, **control: Any) -> Dict[str, Any]:
    template = _load_template(code, allow_disabled=True, **control)
    return {
        "template_code": code,
        "purpose": template.purpose,
        "subject_template": template.subject_template,
        "source": template.source,  # "db" (customized) or "code" (default)
        "version": template.version,
        "is_customized": template.source == "db",
        "is_enabled": template.is_enabled,
        "is_dynamic": template.is_dynamic,
        "revision": template.revision,
        "disabled_at": template.disabled_at,
        "disabled_by": template.disabled_by,
        "required_variables": list(template.required_variables),
        "allowed_variables": sorted(allowed_variables(code, template.allowed_variables)),
    }


def _check_revision(active: TransactionalEmailTemplate, body) -> None:
    expected = getattr(body, "expected_revision", None)
    if expected is not None and active.revision != expected:
        raise HTTPException(status_code=409, detail="The template changed. Review the current version.")


def _test_address(user_id: str) -> tuple[str, str] | None:
    for row in list_user_emails(user_id) or []:
        if row.get("status") == "activated" and not row.get("removed_at"):
            email = str(row.get("email_normalized") or "").strip()
            if single_recipient(email):
                return email, str(row.get("email_masked") or "your address")
    return None


def _test_capability(template: TransactionalEmailTemplate, user_id: str) -> str:
    """Advisory only. GET must not consume quota or acquire delivery reservations."""
    if not template.is_enabled:
        return "disabled"
    try:
        config = load_email_config(validate_real_send_guard=True)
        if config.provider not in {"mailpit", "fake"} or not validate_email_readiness(config).ready:
            return "capture_unavailable"
        address = _test_address(user_id)
        if not address:
            return "no_verified_address"
        digest = hash_route_value(address[0], config)
        if not digest or delivery_blocked(digest, db_email.is_recipient_suppressed):
            return "blocked"
        return "available"
    except Exception:
        return "unavailable"


def _resolve_draft(code: str, body: Optional[TemplatePreviewRequest]) -> TransactionalEmailTemplate:
    """Return either the validated draft template or the active resolved one."""

    active = _load_template(code, allow_disabled=True)
    _check_revision(active, body)
    if body is not None and body.model_fields_set.intersection(TemplateDraft.model_fields):
        validate_template_draft(
            template_code=code,
            subject_template=body.subject_template or "",
            html_template=body.html_template or "",
            text_template=body.text_template or "",
            purpose=active.purpose,
            allowed_variable_names=active.allowed_variables,
            required_variable_names=active.required_variables,
        )
        return TransactionalEmailTemplate(
            code=code,
            purpose=active.purpose,
            subject_template=body.subject_template or "",
            html_template=body.html_template or "",
            text_template=body.text_template or "",
            required_variables=active.required_variables,
            allowed_variables=active.allowed_variables,
            is_dynamic=active.is_dynamic,
            is_enabled=active.is_enabled,
            revision=active.revision,
        )
    return active


def _normalize_template_code(value: str) -> str:
    code = str(value or "").strip().lower()
    if not _TEMPLATE_CODE_RE.match(code):
        raise ValidationError(
            message="template_code must be lowercase snake_case",
            error_code=ErrorCode.INVALID_INPUT,
        )
    if code in TEMPLATES or code in TRANSACTIONAL_TEMPLATE_CODES:
        raise ValidationError(
            message="template_code collides with a built-in template",
            error_code=ErrorCode.INVALID_INPUT,
        )
    return code


def _normalize_variable_names(
    values: list[str],
    *,
    field_name: str,
    allow_empty: bool = True,
) -> tuple[str, ...]:
    normalized: list[str] = []
    for value in values or []:
        name = str(value or "").strip()
        if not _VARIABLE_NAME_RE.match(name):
            raise ValidationError(
                message=f"{field_name} contains an invalid template variable name",
                error_code=ErrorCode.INVALID_INPUT,
            )
        if name not in normalized:
            normalized.append(name)
    if not normalized and not allow_empty:
        raise ValidationError(
            message=f"{field_name} must include at least one variable",
            error_code=ErrorCode.INVALID_INPUT,
        )
    return tuple(normalized)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
@router.get("")
@log_and_handle_errors(
    operation_name="list_email_templates",
    activity_type=ActivityType.ADMIN_ACTION,
    log_success=False,
)
async def list_email_templates(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """List every template code, built-in and dynamic, with its active version and state.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or `access_token`
    cookie) of a root user; other users get 403.

    **Responses:** 200 with `templates` sorted by code. Each entry has `source` (`db` for a
    stored version, `code` for the in-code default), `version`, `revision`, `is_enabled`,
    `is_dynamic`, disable metadata and the allowed/required variable lists. Bodies are
    not included; fetch one code for those. 400 if template state cannot be read.
    \f
    The catalog is read once for every code, with the checks ``GET /{template_code}`` applies.
    """

    _require_root(log_context)
    try:
        controls = load_template_controls()
    except EmailTemplateLookupError as exc:
        raise _template_state_unavailable() from exc
    codes = set(TEMPLATES) | set(controls)
    templates = [_summary(code, control=controls.get(code)) for code in sorted(code for code in codes if code)]
    return {"templates": templates, "generated_at": _now_iso()}


def _dynamic_draft(body: TemplateCreateRequest) -> tuple[TransactionalEmailTemplate, dict[str, object]]:
    code = _normalize_template_code(body.template_code)
    purpose = str(body.purpose or "").strip().lower()
    if purpose not in DYNAMIC_TEMPLATE_PURPOSES:
        raise ValidationError(
            message="Dynamic templates are limited to internal delivery purposes",
            error_code=ErrorCode.INVALID_INPUT,
        )
    allowed = _normalize_variable_names(body.allowed_variables, field_name="allowed_variables")
    required = _normalize_variable_names(body.required_variables, field_name="required_variables")
    if set(required) - set(allowed):
        raise ValidationError(
            message="required_variables must be a subset of allowed_variables",
            error_code=ErrorCode.INVALID_INPUT,
        )

    try:
        summary = validate_template_draft(
            template_code=code,
            purpose=purpose,
            allowed_variable_names=allowed,
            required_variable_names=required,
            subject_template=body.subject_template,
            html_template=body.html_template,
            text_template=body.text_template,
        )
    except TemplateValidationError as exc:
        raise ValidationError(message=str(exc), error_code=ErrorCode.INVALID_INPUT) from exc

    return TransactionalEmailTemplate(
        code=code, purpose=purpose, allowed_variables=allowed, required_variables=required,
        subject_template=body.subject_template, html_template=body.html_template,
        text_template=body.text_template, is_dynamic=True,
    ), summary


def _preview(template: TransactionalEmailTemplate) -> dict[str, Any]:
    code = template.code
    samples = sample_variables(code, template.allowed_variables)
    rendered = render_template_parts(replace(template, is_enabled=True), samples)
    return {
        "template_code": code,
        "revision": template.revision,
        "subject": rendered.subject,
        "html": rendered.html,
        "text": rendered.text,
        "sample_variables": samples,
        "generated_at": _now_iso(),
    }


@router.post("/preview-new")
@log_and_handle_errors(
    operation_name="preview_new_email_template",
    activity_type=ActivityType.ADMIN_ACTION,
    log_success=False,
)
async def preview_new_email_template(
    body: TemplateCreateRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """Render an unsaved dynamic template for root using the same checks as creation.

    The draft uses synthetic variables. It has no revision and reserves no code.
    """
    _require_root(log_context)
    template, _ = _dynamic_draft(body)
    try:
        return _preview(template)
    except (EmailTemplateError, TemplateValidationError) as exc:
        raise ValidationError(message=str(exc), error_code=ErrorCode.INVALID_INPUT) from exc


@router.post("")
@log_and_handle_errors(
    operation_name="create_email_template",
    activity_type=ActivityType.ADMIN_ACTION,
    log_success=True,
)
async def create_email_template(
    body: TemplateCreateRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """Create a dynamic (non-built-in) template code and activate its version 1.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or `access_token`
    cookie) of a root user; other users get 403.

    **Request:** flat JSON `TemplateCreateRequest`. The draft is validated (placeholder
    allowlist, required variables referenced, HTML safety, test render) before saving.

    **Responses:** 200 with the code, `version: 1`, `revision` and `used_variables`.
    400 for a code that is not snake_case or collides with a built-in, a purpose other
    than `delivery_operation`/`security_notification`, invalid variable names,
    `required_variables` not within `allowed_variables`, or a failing draft. 409 if the
    code already exists.
    """

    _require_root(log_context)
    template, summary = _dynamic_draft(body)
    code, purpose = template.code, template.purpose
    allowed, required = template.allowed_variables, template.required_variables

    result = db_email_templates.create_dynamic_template(
        template_id=f"emt-{uuid.uuid4()}",
        template_code=code,
        purpose=purpose,
        allowed_variables=allowed,
        required_variables=required,
        subject_template=body.subject_template,
        html_template=body.html_template,
        text_template=body.text_template,
    )
    if (not result or result.get("version") != 1 or result.get("revision") != 1):
        raise HTTPException(status_code=503, detail="Could not confirm template creation")
    _audit(
        log_context,
        "email_template_created",
        {"template_code": code, "purpose": purpose, "version": 1},
    )
    return {
        "success": True,
        "template_code": code,
        "purpose": purpose,
        "version": result["version"],
        "revision": result["revision"],
        "is_dynamic": True,
        "is_enabled": True,
        "used_variables": summary.get("used_variables"),
        "created_at": _now_iso(),
    }


@router.get("/{template_code}")
@log_and_handle_errors(
    operation_name="get_email_template",
    activity_type=ActivityType.ADMIN_ACTION,
    log_success=False,
)
async def get_email_template(
    template_code: Annotated[str, Path(description=_TEMPLATE_CODE_DESCRIPTION)],
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """Return a template's active subject, HTML and text, variable lists, default and version history.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or `access_token`
    cookie) of a root user; other users get 403.

    **Responses:** 200 with the active parts, `source`, `version`, `revision`,
    `is_enabled`, `default` (the in-code parts for built-in codes, `null` for dynamic
    ones) and `versions` (each stored version's subject, `is_active` and `created_at`).
    `field_rules` describes placement constraints. `test_delivery` reports capture eligibility
    at read time. Authorization and quota are checked on every attempt.
    Disabled templates are returned too. 404 for an unknown code; 400 if template state
    cannot be read.
    """

    _require_root(log_context)
    code = _require_known_code(template_code)
    template = _load_template(code, allow_disabled=True)
    versions = db_email_templates.list_template_versions(code) or []
    payload = {
        "template_code": code,
        "purpose": template.purpose,
        "source": template.source,
        "version": template.version,
        "is_customized": template.source == "db",
        "is_enabled": template.is_enabled,
        "is_dynamic": template.is_dynamic,
        "revision": template.revision,
        "disabled_at": template.disabled_at,
        "disabled_by": template.disabled_by,
        "subject_template": template.subject_template,
        "html_template": template.html_template,
        "text_template": template.text_template,
        "required_variables": list(template.required_variables),
        "allowed_variables": sorted(allowed_variables(code, template.allowed_variables)),
        "field_rules": editor_rules(template),
        "test_delivery": _test_capability(template, log_context.user_id),
        "default": None if template.is_dynamic else {
            "subject_template": TEMPLATES[code].subject_template,
            "html_template": TEMPLATES[code].html_template,
            "text_template": TEMPLATES[code].text_template,
        },
        "versions": [
            {
                "version": row.get("version"),
                "subject_template": row.get("subject_template"),
                "is_active": bool(row.get("is_active")),
                "created_at": _iso(row.get("created_at")),
            }
            for row in versions
        ],
        "generated_at": _now_iso(),
    }
    return payload


@router.put("/{template_code}")
@log_and_handle_errors(
    operation_name="update_email_template",
    activity_type=ActivityType.ADMIN_ACTION,
    log_success=True,
)
async def update_email_template(
    template_code: Annotated[str, Path(description=_TEMPLATE_CODE_DESCRIPTION)],
    body: TemplateUpdate,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """Validate a complete draft and save it as the new active version of a template.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or `access_token`
    cookie) of a root user; other users get 403.

    **Request:** flat JSON `TemplateUpdate` with all three parts and optional `expected_revision`, checked against this
    code's variable allowlist and required variables, the HTML safety rules and a test
    render.

    **Effect:** stores the next version number and activates it. For a built-in code this
    creates a stored customization (`source` becomes `db`). Saving re-enables a disabled
    template.

    **Responses:** 200 with the new `version`, `revision` and `used_variables`; 400 on
    validation failure, 404 for an unknown code and 409 if the catalog revision changed.
    """

    _require_root(log_context)
    code = _require_known_code(template_code)
    previous = _load_template(code, allow_disabled=True)
    _check_revision(previous, body)

    try:
        summary = validate_template_draft(
            template_code=code,
            subject_template=body.subject_template,
            html_template=body.html_template,
            text_template=body.text_template,
            purpose=previous.purpose,
            allowed_variable_names=previous.allowed_variables,
            required_variable_names=previous.required_variables,
        )
    except TemplateValidationError as exc:
        raise ValidationError(message=str(exc), error_code=ErrorCode.INVALID_INPUT) from exc

    result = db_email_templates.save_and_activate_template(
        template_id=f"emt-{uuid.uuid4()}",
        template_code=code,
        subject_template=body.subject_template,
        html_template=body.html_template,
        text_template=body.text_template,
        expected_revision=previous.revision,
    )
    if result and result.get("request_status") == "revision_conflict":
        raise HTTPException(status_code=409, detail="The template changed. Review the current version.")
    new_version = (result or {}).get("version")
    if type(new_version) is not int or new_version < 1:
        raise HTTPException(status_code=503, detail="Could not confirm the saved version")

    _audit(
        log_context,
        "email_template_updated",
        {
            "template_code": code,
            "new_version": new_version,
            "previous_version": previous.version,
            "previous_source": previous.source,
        },
    )

    return {
        "success": True,
        "template_code": code,
        "version": new_version,
        "revision": (result or {}).get("revision"),
        "is_enabled": True,
        "used_variables": summary.get("used_variables"),
        "updated_at": _now_iso(),
    }


@router.post("/{template_code}/preview")
@log_and_handle_errors(
    operation_name="preview_email_template",
    activity_type=ActivityType.ADMIN_ACTION,
    log_success=False,
)
async def preview_email_template(
    template_code: Annotated[str, Path(description=_TEMPLATE_CODE_DESCRIPTION)],
    body: TemplatePreviewRequest | None = None,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """Render a draft, or the active version, with server-side sample variables; nothing is saved or sent.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or `access_token`
    cookie) of a root user; other users get 403.

    **Request:** optional JSON body. With no body, or no draft fields, the active version
    is rendered. If any of `subject_template`, `html_template` or `text_template` is sent,
    it is treated as a complete draft: all three parts must be present and valid.

    **Responses:** 200 with the rendered `subject`, `html`, `text` and the
    `sample_variables` used; the output matches what the email worker would send.
    Disabled templates can still be previewed. 400 on validation or render failure; 404
    for an unknown code.
    \f
    The dashboard renders the returned HTML inside a script-less sandboxed iframe.
    """

    _require_root(log_context)
    code = _require_known_code(template_code)
    try:
        return _preview(_resolve_draft(code, body))
    except (EmailTemplateError, TemplateValidationError) as exc:
        raise ValidationError(message=str(exc), error_code=ErrorCode.INVALID_INPUT) from exc


@router.delete("/{template_code}")
@log_and_handle_errors(
    operation_name="disable_email_template",
    activity_type=ActivityType.ADMIN_ACTION,
    log_success=True,
)
async def disable_email_template(
    template_code: Annotated[str, Path(description=_TEMPLATE_CODE_DESCRIPTION)],
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """Disable a template code while keeping its catalog entry and version history.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or `access_token`
    cookie) of a root user; other users get 403.

    **Effect:** the code stays listed with `is_enabled: false`. The email worker cancels
    queued messages that use it (`EMAIL_TEMPLATE_DISABLED`) instead of sending them, and
    `POST /internal/email/send-template` and send-test reject it. Built-in codes (for
    example activation or password reset) can be disabled as well, which stops those
    emails. `PUT` or rollback re-enables the code.

    **Responses:** 200 with `is_enabled: false` and the new `revision`; 404 for an unknown
    code.
    """

    _require_root(log_context)
    code = _require_known_code(template_code)
    previous = _load_template(code, allow_disabled=True)
    result = db_email_templates.disable_template(
        template_code=code,
        disabled_by=getattr(log_context, "user_id", None),
    )
    _audit(
        log_context,
        "email_template_disabled",
        {
            "template_code": code,
            "previous_version": previous.version,
            "previous_revision": previous.revision,
        },
    )
    return {
        "success": True,
        "template_code": code,
        "is_enabled": False,
        "revision": (result or {}).get("revision"),
        "disabled_at": _now_iso(),
    }


@router.post("/{template_code}/send-test")
@log_and_handle_errors(
    operation_name="send_test_email_template",
    activity_type=ActivityType.ADMIN_ACTION,
    log_success=True,
)
async def send_test_email_template(
    template_code: Annotated[str, Path(description=_TEMPLATE_CODE_DESCRIPTION)],
    body: TemplatePreviewRequest | None = None,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """Send a rendered test of a draft or the active version to the caller's own verified email address.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or `access_token`
    cookie) of a root user; other users get 403.

    **Request:** optional JSON body with the same draft semantics as preview. The
    recipient cannot be chosen: it is the caller's first activated email address.

    **Effect:** sent immediately through the configured provider, bypassing the outbox,
    with subject prefix `[TEST] ` and header `X-Email-Template-Test: true`, using the
    template's sample variables. The audit entry redacts the recipient.

    **Responses:** 200 with the masked recipient and provider. 400 when the template is
    disabled, the caller has no activated email, email delivery is not ready, the draft is
    invalid, the provider rejects the send, or the shared email send rate limits are
    exhausted (error code `INT_7005`). 404 for an unknown code, 409 for a stale revision,
    503 when a capture transport or authorization check is unavailable.
    """

    _require_root(log_context)
    code = _require_known_code(template_code)
    try:
        template = _resolve_draft(code, body)
        if not template.is_enabled:
            raise ValidationError(message="Email template is disabled", error_code=ErrorCode.INVALID_INPUT)
        message_id = f"emt-test-{uuid.uuid4()}"
        rendered = render_template_parts(
            template, sample_variables(code, template.allowed_variables), message_id=message_id,
        )
    except (EmailTemplateError, TemplateValidationError) as exc:
        raise ValidationError(message=str(exc), error_code=ErrorCode.INVALID_INPUT) from exc

    address = _test_address(log_context.user_id)
    if not address:
        raise ValidationError(
            message="You have no verified email address on file to receive a test email",
            error_code=ErrorCode.INVALID_INPUT,
        )
    recipient_email, recipient_masked = address
    config = load_email_config(validate_real_send_guard=True)
    if config.provider not in {"mailpit", "fake"}:
        raise HTTPException(status_code=503, detail="Direct test delivery requires a capture transport")
    readiness = validate_email_readiness(config)
    if not readiness.ready:
        raise ValidationError(
            message=f"Email delivery is not ready (status: {readiness.status}); cannot send a test",
            error_code=ErrorCode.INVALID_INPUT,
        )

    # Rate-limit test sends per ROOT user (non-PII keys).
    recipient_hash = hash_route_value(recipient_email, config)
    try:
        EmailRateLimiter().check_send_request(
            purpose=_SEND_TEST_PURPOSE,
            recipient_hash=recipient_hash.hex() if recipient_hash else log_context.user_id,
            user_id=log_context.user_id,
            ip_address=getattr(log_context, "ip_address", None) or "unknown",
        )
    except RateLimitExceeded as exc:
        raise ValidationError(
            message="Too many test emails; please wait before sending another",
            error_code=ErrorCode.RATE_LIMIT_EXCEEDED,
        ) from exc

    try:
        permitted = not delivery_blocked(recipient_hash, db_email.is_recipient_suppressed) and (
            db_email.authorize_email_test(
                user_id=log_context.user_id, recipient_hash=recipient_hash,
                template_code=code, revision=template.revision,
            ) is True
        )
    except Exception:
        raise HTTPException(status_code=503, detail="Test delivery authorization unavailable") from None
    if not permitted:
        raise ValidationError(message="Test delivery is not permitted", error_code=ErrorCode.INVALID_INPUT)
    provider = _provider_from_config(config)
    if provider.provider_name != config.provider:
        raise HTTPException(status_code=503, detail="Test delivery provider unavailable")
    send_request = EmailSendRequest(
        message_id=message_id,
        from_address=config.from_address or "no-reply@example.invalid",
        to=[recipient_email],
        subject=f"[TEST] {rendered.subject}",
        html=rendered.html,
        text=rendered.text,
        headers={**rendered.headers, "X-Email-Template-Test": "true"},
        tags={**rendered.tags, "test": "true"},
        idempotency_key=message_id,
        reply_to=config.reply_to_address,
    )
    try:
        result = provider.send(send_request)
        if (result.provider != config.provider or result.status != "sent"
                or not str(result.provider_message_id or "").strip()):
            raise EmailProviderError("Unconfirmed delivery result", retryable=False)
    except EmailProviderError:
        logger.warning("email template test send failed")
        raise ValidationError(
            message="Test email could not be sent by the provider",
            error_code=ErrorCode.INVALID_INPUT,
        ) from None

    _audit(
        log_context,
        "email_template_test_sent",
        {"template_code": code, "provider": config.provider, "recipient": "[REDACTED]"},
    )

    return {
        "success": True,
        "template_code": code,
        "recipient_masked": recipient_masked,
        "provider": config.provider,
        "sent_at": _now_iso(),
    }


@router.post("/{template_code}/rollback")
@log_and_handle_errors(
    operation_name="rollback_email_template",
    activity_type=ActivityType.ADMIN_ACTION,
    log_success=True,
)
async def rollback_email_template(
    template_code: Annotated[str, Path(description=_TEMPLATE_CODE_DESCRIPTION)],
    body: TemplateRollbackRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    log_context: LogContext = None,
) -> Dict[str, Any]:
    """Re-activate an earlier stored version of a template.

    **Auth:** access token (`Authorization: Bearer <access JWT>` or `access_token`
    cookie) of a root user; other users get 403.

    **Request:** JSON `{"version": <int>}`.

    **Effect:** the stored version is re-validated against the code's current variable
    rules, becomes the only active version, and the template is re-enabled.

    **Responses:** 200 with the activated `version` and new `revision`; 404 if the code
    or version does not exist; 400 if that version no longer passes validation.
    """

    _require_root(log_context)
    code = _require_known_code(template_code)
    state = _load_template(code, allow_disabled=True)

    target = db_email_templates.get_template_version(code, body.version)
    if not target:
        raise NotFoundError(
            message=f"Version {body.version} not found for {code}",
            error_code=ErrorCode.RESOURCE_NOT_FOUND,
        )

    try:
        validate_template_draft(
            template_code=code,
            subject_template=str(target.get("subject_template") or ""),
            html_template=str(target.get("html_template") or ""),
            text_template=str(target.get("text_template") or ""),
            purpose=state.purpose,
            allowed_variable_names=state.allowed_variables,
            required_variable_names=state.required_variables,
        )
    except TemplateValidationError as exc:
        raise ValidationError(message=str(exc), error_code=ErrorCode.INVALID_INPUT) from exc

    previous = state
    result = db_email_templates.rollback_template(template_code=code, version=body.version)

    _audit(
        log_context,
        "email_template_rolled_back",
        {
            "template_code": code,
            "activated_version": body.version,
            "previous_version": previous.version,
        },
    )

    return {
        "success": True,
        "template_code": code,
        "version": body.version,
        "revision": (result or {}).get("revision"),
        "is_enabled": True,
        "rolled_back_at": _now_iso(),
    }
