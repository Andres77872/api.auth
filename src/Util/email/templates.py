"""Transactional-auth email templates.

Trace:
- SDD `email-activation` task 4.7.
- Spec requirement: auth transactional email only; no marketing/broadcast scope.
- Design requirement: templates omit one-click unsubscribe headers and keep
  template variables safe for redacted audit/admin surfaces.

Rendering engine
----------------
Templates are rendered with :class:`string.Template` (``$name`` / ``${name}``
placeholders), NOT ``str.format``/``str.format_map``. This is deliberate and a
security control: ``format``/``format_map`` evaluate attribute and index access
inside ``{...}`` (e.g. ``{x.__class__.__init__.__globals__[...]}``), which is a
server-side template-injection / secret-exfiltration vector once template text
becomes admin-editable (DB-backed templates, see :func:`resolve_template`).
``string.Template`` is logic-less: a placeholder is only ever a bare identifier
mapped to a pre-escaped string value, so there is no attribute/expression
surface. Every identifier used by a template is additionally checked against a
per-code allowlist before substitution.

Template source
---------------
The catalog authorizes each code. Sending requires an enabled control row
and the exact body revision accepted when the message entered the outbox.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, replace
from html import escape
from string import Template
from typing import Any, Mapping

from src.Util.email.security import sanitize_email_log_value

logger = logging.getLogger(__name__)


AUTH_TRANSACTIONAL_SCOPE = "auth_transactional"
DYNAMIC_TEMPLATE_PURPOSES = frozenset({"delivery_operation", "security_notification"})
TRANSACTIONAL_TEMPLATE_CODES = frozenset(
    {
        "email_activation",
        "password_reset",
        "admin_password_reset",
        "security_notification",
        "delivery_operation",
        "patreon_link_proof",
        "email_credit_grant_notification",
    }
)
SENSITIVE_TEMPLATE_VARIABLES = frozenset(
    {
        "activation_link",
        "reset_link",
        "patreon_link_proof_url",
        "action_url",
        "proof_token",
        "token",
        "secret",
        "lookup_id",
        "recipient_email",
        "email",
        "idempotency_key",
    }
)

# Default variables available to every transactional template. Optional values
# are always present (so a template never substitutes a missing key) while the
# per-template ``required_variables`` gate enforces the ones a workflow MUST
# supply.
BASE_TEMPLATE_VARIABLES: tuple[str, ...] = (
    "app_name",
    "recipient_masked",
    "expires_in",
    "support_email",
    "event_title",
    "message",
    "status_summary",
)

# Per-code allowlist of placeholder identifiers an editor may use in the
# subject/html/text of a template. This is the single source of truth shared by
# the render-time validator and the admin save-time validator, and is exposed to
# the dashboard editor's "insert variable" menu. New/arbitrary identifiers are
# rejected.
ALLOWED_TEMPLATE_VARIABLES: dict[str, frozenset[str]] = {
    "email_activation": frozenset(
        {"app_name", "recipient_masked", "expires_in", "support_email", "activation_link"}
    ),
    "password_reset": frozenset(
        {"app_name", "recipient_masked", "expires_in", "support_email", "reset_link"}
    ),
    "admin_password_reset": frozenset(
        {"app_name", "recipient_masked", "expires_in", "support_email", "reset_link", "admin_notice"}
    ),
    "security_notification": frozenset(
        {"app_name", "support_email", "event_title", "message"}
    ),
    "delivery_operation": frozenset(
        {"app_name", "support_email", "status_summary"}
    ),
    "patreon_link_proof": frozenset(
        {
            "app_name",
            "recipient_masked",
            "expires_in",
            "expires_at",
            "support_email",
            "patreon_link_proof_url",
            "proof_token",
            "lookup_id",
        }
    ),
    "email_credit_grant_notification": frozenset(
        {
            "app_name",
            "recipient_masked",
            "credits",
            "action_url",
            "expires_at",
            "support_email",
            "expires_in",
        }
    ),
}


class EmailTemplateError(ValueError):
    """Raised when a transactional template cannot be rendered safely."""


class EmailTemplateDisabled(EmailTemplateError):
    """Raised when a template code is known but explicitly disabled."""


class EmailTemplateLookupError(EmailTemplateError):
    """Raised when current DB template state cannot be read safely."""


@dataclass(frozen=True)
class TransactionalEmailTemplate:
    code: str
    purpose: str
    subject_template: str
    html_template: str
    text_template: str
    required_variables: tuple[str, ...] = ()
    # Provenance of the resolved template. ``version`` is the DB version number
    # when sourced from the ``email_templates`` table, else ``None`` for the
    # in-code fallback.
    version: int | None = None
    source: str = "code"
    allowed_variables: tuple[str, ...] | None = None
    is_dynamic: bool = False
    is_enabled: bool = True
    revision: int | None = None
    disabled_at: str | None = None
    disabled_by: str | None = None


@dataclass(frozen=True)
class RenderedEmailTemplate:
    template_code: str
    purpose: str
    subject: str
    html: str
    text: str
    headers: dict[str, str]
    tags: dict[str, str]
    redaction_safe_variables: dict[str, str]


def _clean_text(value: Any) -> str:
    """Render a value as single-line-ish text without header/control injection."""

    text = str(value if value is not None else "")
    return " ".join(text.replace("\r", " ").replace("\n", " ").split())


def _as_bool(value: Any, *, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on"}
    return bool(value)


def _decode_variable_list(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            value = [part.strip() for part in value.split(",") if part.strip()]
    if not isinstance(value, (list, tuple, set)):
        return ()
    return tuple(dict.fromkeys(str(item).strip() for item in value if str(item).strip()))


def allowed_variables(
    template_code: str,
    allowed_variable_names: tuple[str, ...] | frozenset[str] | None = None,
) -> frozenset[str]:
    """Return the placeholder identifiers an editor may use for a template."""

    if allowed_variable_names is not None:
        return frozenset(allowed_variable_names)
    code = str(template_code or "").strip().lower()
    return ALLOWED_TEMPLATE_VARIABLES.get(code, frozenset(BASE_TEMPLATE_VARIABLES))


def template_identifiers(text: str) -> set[str]:
    """Return the ``$``-placeholder identifiers used in a template string.

    Raises :class:`EmailTemplateError` if the string contains a malformed
    placeholder (e.g. a stray ``$``), which is itself a rejection signal for
    admin-supplied template bodies.
    """

    tpl = Template(text)
    if not tpl.is_valid():
        raise EmailTemplateError("template contains an invalid $ placeholder")
    return set(tpl.get_identifiers())


def _template_fields(template: TransactionalEmailTemplate) -> set[str]:
    fields: set[str] = set()
    for raw_template in (template.subject_template, template.html_template, template.text_template):
        fields |= template_identifiers(raw_template)
    return fields


def validate_template_identifiers(
    *,
    template_code: str,
    subject_template: str,
    html_template: str,
    text_template: str,
    allowed_variable_names: tuple[str, ...] | frozenset[str] | None = None,
) -> set[str]:
    """Reject any placeholder not in the per-code allowlist; return the used set.

    Shared by render-time resolution and the admin save path so a DB-managed
    template can never reference an identifier outside the vetted allowlist.
    """

    allowed = allowed_variables(template_code, allowed_variable_names)
    used: set[str] = set()
    for raw_template in (subject_template, html_template, text_template):
        used |= template_identifiers(raw_template)
    unknown = used - set(allowed)
    if unknown:
        raise EmailTemplateError(
            "template uses variables outside the allowlist: " + ", ".join(sorted(unknown))
        )
    return used


def _base_variables(variables: Mapping[str, Any] | None) -> dict[str, str]:
    raw = dict(variables or {})
    raw.setdefault("app_name", "Magic Auth")
    raw.setdefault("recipient_masked", "your email address")
    raw.setdefault("expires_in", "24 hours")
    raw.setdefault("support_email", "support")
    raw.setdefault("event_title", "Security notification")
    raw.setdefault("message", "A security event occurred on your account.")
    raw.setdefault("status_summary", "A delivery operation was recorded.")
    return {key: _clean_text(value) for key, value in raw.items()}


def _html_variables(values: Mapping[str, str]) -> dict[str, str]:
    return {key: escape(value, quote=True) for key, value in values.items()}


def _substitute(template_text: str, values: Mapping[str, str]) -> str:
    """Render one template string with string.Template (strict substitution).

    Uses ``.substitute`` (not ``.safe_substitute``) so a missing identifier is a
    hard error rather than a silently-unrendered ``$token`` in delivered mail.
    """

    try:
        return Template(template_text).substitute(values)
    except KeyError as exc:
        raise EmailTemplateError(f"missing template variable: {exc.args[0]}") from exc
    except ValueError as exc:
        raise EmailTemplateError(f"invalid template placeholder: {exc}") from exc


def _redaction_safe_variables(values: Mapping[str, str]) -> dict[str, str]:
    safe: dict[str, str] = {}
    for key, value in values.items():
        normalized_key = key.lower()
        if normalized_key in SENSITIVE_TEMPLATE_VARIABLES or normalized_key.endswith("_link"):
            safe[key] = "[REDACTED]"
        else:
            safe[key] = sanitize_email_log_value(value)
    return safe


# ---------------------------------------------------------------------------
# Best-practice transactional layout (shared by the in-code defaults / DB seed)
# ---------------------------------------------------------------------------
# Notes:
# - Table-based, ~600px centered container with role="presentation" for AT.
# - Inlined element styles + a small <style> head for things that cannot be
#   inlined (dark-mode media query, mobile width). color-scheme meta opts in to
#   native dark rendering; off-white/off-dark palette avoids forced inversion.
# - Placeholders are ``$name``; literal ``{ }`` in CSS need no escaping.
_BASE_STYLE = (
    "<style>"
    "body{margin:0;padding:0;background:#f4f5f7;}"
    "a{color:#2563eb;}"
    "@media (prefers-color-scheme:dark){"
    ".email-bg{background:#0b0d12!important;}"
    ".email-card{background:#15181f!important;}"
    ".email-heading{color:#f3f4f6!important;}"
    ".email-text{color:#d1d5db!important;}"
    ".email-muted{color:#9aa4b2!important;}"
    "}"
    "@media (max-width:620px){.email-container{width:100%!important;}}"
    "</style>"
)


def _button(href_placeholder: str, label: str) -> str:
    return (
        '<table role="presentation" cellpadding="0" cellspacing="0" style="margin:24px 0;">'
        '<tr><td align="center" bgcolor="#2563eb" style="border-radius:8px;">'
        f'<a href="{href_placeholder}" '
        'style="display:inline-block;padding:13px 30px;font-family:Arial,Helvetica,sans-serif;'
        'font-size:16px;font-weight:bold;line-height:20px;color:#ffffff;text-decoration:none;'
        'border-radius:8px;">'
        f"{label}</a>"
        "</td></tr></table>"
    )


def _paragraph(content: str, *, muted: bool = False, margin: str = "0 0 16px") -> str:
    css_class = "email-muted" if muted else "email-text"
    color = "#6b7280" if muted else "#1f2933"
    return (
        f'<p class="{css_class}" style="margin:{margin};font-family:Arial,Helvetica,sans-serif;'
        f'font-size:15px;line-height:22px;color:{color};">{content}</p>'
    )


def _heading(text: str) -> str:
    return (
        f'<h1 class="email-heading" style="margin:0 0 18px;font-family:Arial,Helvetica,sans-serif;'
        f'font-size:22px;line-height:28px;color:#111827;">{text}</h1>'
    )


def _link_fallback(href_placeholder: str) -> str:
    return (
        _paragraph("Or copy and paste this link into your browser:", muted=True, margin="0 0 6px")
        + '<p style="margin:0 0 18px;font-family:Arial,Helvetica,sans-serif;font-size:13px;'
        'line-height:20px;word-break:break-all;">'
        f'<a href="{href_placeholder}">{href_placeholder}</a></p>'
    )


def _document(*, title: str, preheader: str, content_html: str) -> str:
    return (
        "<!DOCTYPE html>"
        '<html lang="en" style="margin:0;padding:0;">'
        "<head>"
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="x-apple-disable-message-reformatting" content="">'
        '<meta name="color-scheme" content="light dark">'
        '<meta name="supported-color-schemes" content="light dark">'
        f"<title>{title}</title>"
        + _BASE_STYLE
        + "</head>"
        '<body class="email-bg" style="margin:0;padding:0;background:#f4f5f7;">'
        '<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;opacity:0;color:transparent;">'
        f"{preheader}"
        "</div>"
        '<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;">'
        "&#8199;&#65279;&#8199;&#65279;&#8199;&#65279;&#8199;&#65279;&#8199;&#65279;"
        "</div>"
        '<table role="presentation" class="email-bg" width="100%" cellpadding="0" cellspacing="0" '
        'style="background:#f4f5f7;border-collapse:collapse;"><tr>'
        '<td align="center" style="padding:24px 12px;">'
        '<table role="presentation" class="email-container email-card" width="600" cellpadding="0" '
        'cellspacing="0" style="width:600px;max-width:600px;background:#ffffff;border-radius:12px;'
        'border-collapse:separate;"><tr>'
        '<td style="padding:32px 36px;">'
        + content_html
        + "</td></tr></table>"
        '<table role="presentation" class="email-container" width="600" cellpadding="0" cellspacing="0" '
        'style="width:600px;max-width:600px;border-collapse:collapse;"><tr>'
        '<td style="padding:16px 36px 4px;">'
        '<p class="email-muted" style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:12px;'
        'line-height:18px;color:#9aa4b2;">'
        "This is an automated message from $app_name. Please do not reply to this email."
        "</p>"
        "</td></tr></table>"
        "</td></tr></table>"
        "</body></html>"
    )


# ---------------------------------------------------------------------------
# In-code defaults (also the DB seed and the always-available fallback).
# ---------------------------------------------------------------------------
TEMPLATES: dict[str, TransactionalEmailTemplate] = {
    "email_activation": TransactionalEmailTemplate(
        code="email_activation",
        purpose="email_activation",
        subject_template="Activate your $app_name email",
        required_variables=("activation_link",),
        html_template=_document(
            title="Activate your email",
            preheader="Confirm your email address to finish setting up your account.",
            content_html=(
                _heading("Activate your email")
                + _paragraph("Use the button below to activate $recipient_masked for $app_name.")
                + _button("$activation_link", "Activate email")
                + _link_fallback("$activation_link")
                + _paragraph(
                    "This link expires in $expires_in. If you did not request this, you can safely "
                    "ignore this message.",
                    muted=True,
                    margin="0",
                )
            ),
        ),
        text_template=(
            "Activate your $app_name email\n"
            "=============================\n\n"
            "Use this link to activate $recipient_masked for $app_name:\n\n"
            "$activation_link\n\n"
            "This link expires in $expires_in. If you did not request this, you can safely ignore "
            "this message."
        ),
    ),
    "password_reset": TransactionalEmailTemplate(
        code="password_reset",
        purpose="password_reset",
        subject_template="Reset your $app_name password",
        required_variables=("reset_link",),
        html_template=_document(
            title="Reset your password",
            preheader="Use the link inside to choose a new password.",
            content_html=(
                _heading("Reset your password")
                + _paragraph("Use the button below to reset your $app_name password.")
                + _button("$reset_link", "Reset password")
                + _link_fallback("$reset_link")
                + _paragraph(
                    "This link expires in $expires_in. If you did not request this, you can safely "
                    "ignore this message.",
                    muted=True,
                    margin="0",
                )
            ),
        ),
        text_template=(
            "Reset your $app_name password\n"
            "=============================\n\n"
            "Use this link to reset your $app_name password:\n\n"
            "$reset_link\n\n"
            "This link expires in $expires_in. If you did not request this, you can safely ignore "
            "this message."
        ),
    ),
    "admin_password_reset": TransactionalEmailTemplate(
        code="admin_password_reset",
        purpose="admin_password_reset",
        subject_template="Reset your $app_name password",
        required_variables=("reset_link", "admin_notice"),
        html_template=_document(
            title="Reset your password",
            preheader="An administrator requested a password reset for your account.",
            content_html=(
                _heading("Reset your password")
                + _paragraph("$admin_notice")
                + _button("$reset_link", "Reset password")
                + _link_fallback("$reset_link")
                + _paragraph(
                    "This link expires in $expires_in. If this looks wrong, contact $support_email.",
                    muted=True,
                    margin="0",
                )
            ),
        ),
        text_template=(
            "Reset your $app_name password\n"
            "=============================\n\n"
            "$admin_notice\n\n"
            "$reset_link\n\n"
            "This link expires in $expires_in. If this looks wrong, contact $support_email."
        ),
    ),
    "security_notification": TransactionalEmailTemplate(
        code="security_notification",
        purpose="security_notification",
        subject_template="$app_name security notification",
        required_variables=("message",),
        html_template=_document(
            title="Security notification",
            preheader="A security event was recorded on your account.",
            content_html=(
                _heading("$event_title")
                + _paragraph("$message")
                + _paragraph(
                    "If this was not you, review your account security immediately.",
                    muted=True,
                    margin="0",
                )
            ),
        ),
        text_template=(
            "$event_title\n\n"
            "$message\n\n"
            "If this was not you, review your account security immediately."
        ),
    ),
    "delivery_operation": TransactionalEmailTemplate(
        code="delivery_operation",
        purpose="delivery_operation",
        subject_template="$app_name delivery update",
        required_variables=("status_summary",),
        html_template=_document(
            title="Delivery update",
            preheader="A transactional email delivery update.",
            content_html=(
                _heading("Delivery update")
                + _paragraph("Transactional email delivery update:")
                + _paragraph("$status_summary", muted=True, margin="0")
            ),
        ),
        text_template=("Transactional email delivery update:\n\n$status_summary"),
    ),
    "email_credit_grant_notification": TransactionalEmailTemplate(
        code="email_credit_grant_notification",
        purpose="delivery_operation",
        subject_template="Check your offer for $credits Magic Worlds credits",
        required_variables=("credits", "action_url", "expires_at"),
        html_template=_document(
            title="Magic Worlds credits",
            preheader="Check whether this offer is still available in your Magic Worlds profile.",
            content_html=(
                _heading("Magic Worlds credits")
                + _paragraph(
                    "A Magic Worlds administrator offered <strong>$credits</strong> credits to "
                    "$recipient_masked."
                )
                + _paragraph(
                    "Sign in to Magic Worlds and verify this email address. Open your profile to check "
                    "availability and your balance. The offer may have expired, been withdrawn or already "
                    "been claimed."
                )
                + _button("$action_url", "Check availability")
                + _link_fallback("$action_url")
                + _paragraph("Expiration: $expires_at", muted=True, margin="0")
            ),
        ),
        text_template=(
            "Magic Worlds credits\n"
            "====================\n\n"
            "A Magic Worlds administrator offered $credits credits to $recipient_masked.\n\n"
            "Sign in to Magic Worlds and verify this email address. Open your profile to check "
            "availability and your balance. The offer may have expired, been withdrawn or already "
            "been claimed.\n\n"
            "$action_url\n\n"
            "Expiration: $expires_at"
        ),
    ),
    "patreon_link_proof": TransactionalEmailTemplate(
        code="patreon_link_proof",
        purpose="patreon_link_proof",
        subject_template="Confirm your Patreon link",
        required_variables=("patreon_link_proof_url", "proof_token"),
        html_template=_document(
            title="Confirm your Patreon link",
            preheader="Use this one-time proof to confirm your Patreon membership link.",
            content_html=(
                _heading("Confirm your Patreon link")
                + _paragraph(
                    "Use the button below to confirm the Patreon membership link requested for "
                    "$recipient_masked."
                )
                + _button("$patreon_link_proof_url", "Confirm Patreon link")
                + _link_fallback("$patreon_link_proof_url")
                + _paragraph("One-time proof code: <strong>$proof_token</strong>")
                + _paragraph(
                    "This proof expires at $expires_at. If you did not request this, you can safely "
                    "ignore this message.",
                    muted=True,
                    margin="0",
                )
            ),
        ),
        text_template=(
            "Confirm your Patreon link\n"
            "=========================\n\n"
            "Use this one-time proof to confirm the Patreon membership link requested for "
            "$recipient_masked:\n\n"
            "$patreon_link_proof_url\n\n"
            "Proof code: $proof_token\n\n"
            "This proof expires at $expires_at. If you did not request this, you can safely ignore "
            "this message."
        ),
    ),
}


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _catalog_flags(code: str, row: Mapping[str, Any] | None = None) -> dict[str, Any]:
    row = row or {}
    is_builtin = _as_bool(row.get("is_builtin"), default=code in TEMPLATES)
    catalog_allowed = (
        _decode_variable_list(row.get("allowed_variables"))
        if row.get("allowed_variables") is not None
        else None
    )
    catalog_required = (
        _decode_variable_list(row.get("required_variables"))
        if row.get("required_variables") is not None
        else None
    )
    return {
        "allowed_variables": (
            catalog_allowed
            if catalog_allowed is not None
            else tuple(sorted(ALLOWED_TEMPLATE_VARIABLES.get(code, frozenset(BASE_TEMPLATE_VARIABLES))))
        ),
        "required_variables": (
            catalog_required
            if catalog_required is not None
            else (TEMPLATES[code].required_variables if code in TEMPLATES else ())
        ),
        "purpose": str(row.get("purpose") or (TEMPLATES[code].purpose if code in TEMPLATES else "")).strip(),
        "is_dynamic": not is_builtin,
        "is_enabled": _as_bool(row.get("is_enabled"), default=True),
        "revision": _int_or_none(row.get("revision")),
        "disabled_at": str(row.get("disabled_at")) if row.get("disabled_at") is not None else None,
        "disabled_by": str(row.get("disabled_by")) if row.get("disabled_by") is not None else None,
    }


def _code_template_from_catalog(code: str, row: Mapping[str, Any] | None = None) -> TransactionalEmailTemplate:
    default = TEMPLATES[code]
    flags = _catalog_flags(code, row)
    return TransactionalEmailTemplate(
        code=code,
        purpose=flags["purpose"] or default.purpose,
        subject_template=default.subject_template,
        html_template=default.html_template,
        text_template=default.text_template,
        required_variables=tuple(flags["required_variables"]),
        version=None,
        source="code",
        allowed_variables=tuple(flags["allowed_variables"]),
        is_dynamic=False,
        is_enabled=bool(flags["is_enabled"]),
        revision=flags["revision"],
        disabled_at=flags["disabled_at"],
        disabled_by=flags["disabled_by"],
    )


def _template_from_row(code: str, row: Mapping[str, Any]) -> TransactionalEmailTemplate:
    """Build a template from catalog metadata plus an optional active DB version."""

    flags = _catalog_flags(code, row)
    subject = str(row.get("subject_template") or "")
    html = str(row.get("html_template") or "")
    text = str(row.get("text_template") or "")
    version = _int_or_none(row.get("version"))
    required = tuple(flags["required_variables"])
    allowed = tuple(flags["allowed_variables"])

    if not flags["is_enabled"]:
        if not (subject and html and text) and code in TEMPLATES:
            fallback = _code_template_from_catalog(code, row)
            return TransactionalEmailTemplate(
                code=fallback.code,
                purpose=fallback.purpose,
                subject_template=fallback.subject_template,
                html_template=fallback.html_template,
                text_template=fallback.text_template,
                required_variables=fallback.required_variables,
                version=None,
                source="code",
                allowed_variables=fallback.allowed_variables,
                is_dynamic=fallback.is_dynamic,
                is_enabled=False,
                revision=fallback.revision,
                disabled_at=fallback.disabled_at,
                disabled_by=fallback.disabled_by,
            )
        return TransactionalEmailTemplate(
            code=code,
            purpose=flags["purpose"],
            subject_template=subject,
            html_template=html,
            text_template=text,
            required_variables=required,
            version=version,
            source="db" if version is not None else "catalog",
            allowed_variables=allowed,
            is_dynamic=bool(flags["is_dynamic"]),
            is_enabled=False,
            revision=flags["revision"],
            disabled_at=flags["disabled_at"],
            disabled_by=flags["disabled_by"],
        )

    if not (subject and html and text):
        if (version is None and not (subject or html or text)
                and code in TEMPLATES and not flags["is_dynamic"] and flags["revision"] == 1
                and not row.get("has_versions")
                and row.get("builtin_digest") == template_digest(TEMPLATES[code])):
            return _code_template_from_catalog(code, row)
        raise EmailTemplateError("Incomplete email template version")

    used = validate_template_identifiers(
        template_code=code,
        subject_template=subject,
        html_template=html,
        text_template=text,
        allowed_variable_names=allowed,
    )
    missing_required = [name for name in required if name not in used]
    if missing_required:
        raise EmailTemplateError(
            "DB template row is missing required variable references: "
            + ", ".join(sorted(missing_required))
        )
    return TransactionalEmailTemplate(
        code=code,
        purpose=flags["purpose"],
        subject_template=subject,
        html_template=html,
        text_template=text,
        required_variables=required,
        version=version,
        source="db",
        allowed_variables=allowed,
        is_dynamic=bool(flags["is_dynamic"]),
        is_enabled=bool(flags["is_enabled"]),
        revision=flags["revision"],
        disabled_at=flags["disabled_at"],
        disabled_by=flags["disabled_by"],
    )


def template_digest(template: TransactionalEmailTemplate) -> str:
    """Content identity shared with the MySQL outbox trigger."""
    parts = (template.subject_template, template.html_template, template.text_template)
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


def _catalog_control(code):
    from src.Util.db import db_email_templates

    try:
        row = db_email_templates.get_active_template(code)
    except Exception:
        raise EmailTemplateLookupError("Email template state unavailable") from None
    return _checked_control(code, row)


def _checked_control(code, row):
    if not row:
        raise EmailTemplateError("Missing email template control")
    if (row.get("template_code") != code or row.get("is_enabled") not in (True, False, 0, 1)
            or row.get("is_builtin") not in (True, False, 0, 1)
            or bool(row["is_builtin"]) != (code in TEMPLATES)
            or not row.get("purpose") or not _int_or_none(row.get("revision"))
            or not isinstance(row.get("allowed_variables"), (tuple, list))
            or not isinstance(row.get("required_variables"), (tuple, list))):
        raise EmailTemplateError("Inconsistent email template control")
    return row


def load_template_controls() -> dict[str, Mapping[str, Any]]:
    """Every catalog row with its active version, by code, in one read.

    Pass a code's row (or ``None`` when it has none) to ``resolve_template`` as ``control``
    to resolve many codes without reading the catalog once per code.
    """

    from src.Util.db import db_email_templates

    try:
        rows = db_email_templates.list_active_templates_with_bodies()
    except Exception:
        raise EmailTemplateLookupError("Email template state unavailable") from None
    return {str(row.get("template_code") or "").strip().lower(): row for row in rows or []}


_READ_CONTROL: Any = object()


def resolve_template(
    template_code: str, *, allow_disabled: bool = False, control: Mapping[str, Any] | None = _READ_CONTROL,
) -> TransactionalEmailTemplate:
    """The code's active template, checked as for delivery.

    ``control`` is the code's row from ``load_template_controls``; when omitted it is read.
    """

    from src.Util.email.action_contract import validate_layout

    code = str(template_code or "").strip().lower()
    row = _catalog_control(code) if control is _READ_CONTROL else _checked_control(code, control)
    if not row["is_enabled"] and not allow_disabled:
        raise EmailTemplateDisabled("Email template disabled")
    template = _template_from_row(code, row)
    if template.is_enabled:
        validate_layout(template)
    return template


def pinned_template(message: Mapping[str, Any]) -> TransactionalEmailTemplate:
    """An edit affects future queue entries. An emergency disable affects all of them."""
    from src.Util.db import db_email_templates

    code = str(message.get("template_code") or "")
    control = _catalog_control(code)
    if not control["is_enabled"]:
        raise EmailTemplateDisabled("Email template disabled")
    version = _int_or_none(message.get("template_version"))
    revision = _int_or_none(message.get("template_revision"))
    if not revision or version is None or version < 0 or control["purpose"] != message.get("purpose"):
        raise EmailTemplateError("Missing or invalid email version binding")
    if version == 0:
        if code not in TEMPLATES:
            raise EmailTemplateError("No built-in email template")
        template = _code_template_from_catalog(code, control)
    else:
        if control.get("version") == version:
            row = control
        else:
            try:
                row = db_email_templates.get_template_version(code, version)
            except Exception:
                raise EmailTemplateLookupError("Email template version unavailable") from None
        if not row or row.get("version") != version or row.get("template_code") != code:
            raise EmailTemplateError("Pinned email version missing")
        template = _template_from_row(code, {**control, **row})
    if template_digest(template) != message.get("template_digest"):
        raise EmailTemplateError("Pinned email content changed")
    return replace(template, revision=revision)


def get_transactional_template(template_code: str, *, allow_disabled: bool = False) -> TransactionalEmailTemplate:
    return resolve_template(template_code, allow_disabled=allow_disabled)


_ADMIN_NOTICE = "An authorized administrator requested a password reset for your account."


def render_template_parts(
    template: TransactionalEmailTemplate,
    variables: Mapping[str, Any] | None = None,
    *,
    message_id: str | None = None,
    delivery: bool = False,
) -> RenderedEmailTemplate:
    """Render an explicit template object — the single render funnel.

    This is the one place subject/html/text are turned into a delivered message.
    The worker (via :func:`render_transactional_template`), the admin *preview*,
    and *send-test* all funnel through here so preview is byte-identical to the
    real send. It validates the placeholder allowlist, fills base-variable
    defaults, enforces required variables, HTML-escapes values, and substitutes
    with ``string.Template`` (no attribute/expression surface).

    The returned ``headers`` deliberately excludes ``List-Unsubscribe`` /
    ``List-Unsubscribe-Post``; this subsystem is auth/security email, not
    marketing preference management.
    """

    # Defense in depth: only allowlisted identifiers may appear in any part of
    # the (possibly admin-authored, DB-sourced) template.
    validate_template_identifiers(
        template_code=template.code,
        subject_template=template.subject_template,
        html_template=template.html_template,
        text_template=template.text_template,
        allowed_variable_names=template.allowed_variables,
    )
    if not template.is_enabled:
        raise EmailTemplateDisabled(f"email template is disabled: {sanitize_email_log_value(template.code)}")

    from src.Util.email.action_contract import validate_layout, validate_rendered

    validate_layout(template)
    raw = variables or {}
    if template.code == "admin_password_reset":
        # A caller or an editor cannot erase the reason this email was issued.
        raw = {**raw, "admin_notice": _ADMIN_NOTICE}
    for key in template_identifiers(template.subject_template) | SENSITIVE_TEMPLATE_VARIABLES:
        if any(c in str(raw.get(key, "")) for c in ("\r", "\n", "\x00")):
            raise EmailTemplateError("Control characters in subject or action")
    values = _base_variables(raw)
    missing = [name for name in template.required_variables if not _clean_text(raw.get(name))]
    if missing:
        raise EmailTemplateError(f"missing required template variables: {', '.join(missing)}")

    html_values = _html_variables(values)
    subject = _substitute(template.subject_template, values)
    html = _substitute(template.html_template, html_values)
    text = _substitute(template.text_template, values)
    validate_rendered(template, values, subject, html, text, delivery=delivery)

    headers = {
        "X-Transactional-Scope": AUTH_TRANSACTIONAL_SCOPE,
        "X-Template-Code": template.code,
    }
    if template.version is not None:
        headers["X-Template-Version"] = str(template.version)
    if template.revision is not None:
        headers["X-Template-Revision"] = str(template.revision)
    if message_id:
        headers["X-Entity-Ref-ID"] = _clean_text(message_id)
    headers.pop("List-Unsubscribe-Post", None)
    headers.pop("List-Unsubscribe", None)

    used_values = {key: values.get(key, "") for key in _template_fields(template) if key in values}
    return RenderedEmailTemplate(
        template_code=template.code,
        purpose=template.purpose,
        subject=subject,
        html=html,
        text=text,
        headers=headers,
        tags={
            "scope": AUTH_TRANSACTIONAL_SCOPE,
            "purpose": template.purpose,
            "template": template.code,
            "template_revision": str(template.revision or ""),
        },
        redaction_safe_variables=_redaction_safe_variables(used_values),
    )


def render_transactional_template(
    template_code: str,
    variables: Mapping[str, Any] | None = None,
    *,
    message_id: str | None = None,
) -> RenderedEmailTemplate:
    """Resolve a template (DB active version → in-code fallback) and render it."""

    template = get_transactional_template(template_code)
    return render_template_parts(template, variables, message_id=message_id)


# Realistic, non-sensitive sample values used to render previews / send-tests and
# to smoke-render a draft during validation. Links are obviously fake so a test
# email is never confused with a real one.
_SAMPLE_LINK = "https://example.com/auth/email/verify?token=sample0000000000.preview000000000000"
_SAMPLE_RESET_LINK = "https://example.com/auth/password/reset?token=sample0000000000.preview000000000000"
_SAMPLE_PATREON_LINK = "https://example.com/auth/patreon/link/confirm?token=sample0000000000.preview000000000000"
_SAMPLE_MAGIC_WORLDS_LINK = "https://example.com/"


def _sample_value_for_variable(name: str) -> str:
    samples = {
        "app_name": "Magic Auth",
        "recipient_masked": "j***@example.com",
        "expires_in": "1 hour",
        "expires_at": "2026-01-01T00:15:00Z",
        "support_email": "support@example.com",
        "event_title": "New account event",
        "message": "A security event was recorded on your account.",
        "status_summary": "Your recent email was delivered successfully.",
        "credits": "25",
        "action_url": _SAMPLE_MAGIC_WORLDS_LINK,
        "activation_link": _SAMPLE_LINK,
        "reset_link": _SAMPLE_RESET_LINK,
        "patreon_link_proof_url": _SAMPLE_PATREON_LINK,
        "proof_token": "sample0000000000.preview000000000000",
        "lookup_id": "sample0000000000",
    }
    if name.endswith("_url") and name not in samples:
        return "https://example.test/preview"
    return samples.get(name, f"sample {name.replace('_', ' ')}")


def sample_variables(
    template_code: str,
    allowed_variable_names: tuple[str, ...] | frozenset[str] | None = None,
) -> dict[str, str]:
    """Return safe placeholder sample values for previewing a template."""

    code = str(template_code or "").strip().lower()
    if allowed_variable_names is not None and code not in TEMPLATES:
        return {name: _sample_value_for_variable(name) for name in sorted(allowed_variable_names)}
    common = {
        "app_name": "Magic Auth",
        "recipient_masked": "j***@example.com",
        "expires_in": "24 hours" if code == "email_activation" else "1 hour",
        "support_email": "support@example.com",
    }
    if code == "email_activation":
        return {**common, "activation_link": _SAMPLE_LINK}
    if code == "admin_password_reset":
        return {**common, "reset_link": _SAMPLE_RESET_LINK, "admin_notice": _ADMIN_NOTICE}
    if code == "password_reset":
        return {**common, "reset_link": _SAMPLE_RESET_LINK}
    if code == "security_notification":
        return {
            "app_name": "Magic Auth",
            "support_email": "support@example.com",
            "event_title": "New sign-in to your account",
            "message": "A new sign-in was detected from a new device in San Francisco, US.",
        }
    if code == "delivery_operation":
        return {
            "app_name": "Magic Auth",
            "support_email": "support@example.com",
            "status_summary": "Your recent email was delivered successfully.",
        }
    if code == "patreon_link_proof":
        return {
            **common,
            "expires_in": "15 minutes",
            "expires_at": "2026-01-01T00:15:00Z",
            "patreon_link_proof_url": _SAMPLE_PATREON_LINK,
            "proof_token": "sample0000000000.preview000000000000",
            "lookup_id": "sample0000000000",
        }
    if code == "email_credit_grant_notification":
        return {
            **common,
            "app_name": "Magic Worlds",
            "credits": "25",
            "action_url": _SAMPLE_MAGIC_WORLDS_LINK,
            "expires_at": "No expiration is configured.",
        }
    if allowed_variable_names is not None:
        merged = dict(common)
        for name in allowed_variable_names:
            merged.setdefault(name, _sample_value_for_variable(name))
        return merged
    return common


__all__ = [
    "ALLOWED_TEMPLATE_VARIABLES",
    "AUTH_TRANSACTIONAL_SCOPE",
    "BASE_TEMPLATE_VARIABLES",
    "DYNAMIC_TEMPLATE_PURPOSES",
    "EmailTemplateDisabled",
    "EmailTemplateError",
    "EmailTemplateLookupError",
    "RenderedEmailTemplate",
    "SENSITIVE_TEMPLATE_VARIABLES",
    "TEMPLATES",
    "TRANSACTIONAL_TEMPLATE_CODES",
    "TransactionalEmailTemplate",
    "allowed_variables",
    "get_transactional_template",
    "render_template_parts",
    "render_transactional_template",
    "resolve_template",
    "sample_variables",
    "template_identifiers",
    "validate_template_identifiers",
]
