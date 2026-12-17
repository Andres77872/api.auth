"""Enforce placement of transactional actions before and after substitution."""

from __future__ import annotations

import re
import secrets
from html.parser import HTMLParser
from string import Template
from urllib.parse import urlsplit

from src.Util.email.templates import (
    ALLOWED_TEMPLATE_VARIABLES, DYNAMIC_TEMPLATE_PURPOSES, SENSITIVE_TEMPLATE_VARIABLES,
    TEMPLATES, EmailTemplateError, template_identifiers,
)


_ACTIONS = {
    "email_activation": ("activation_link", "/auth/email/verify"),
    "password_reset": ("reset_link", "/auth/password/reset"),
    "admin_password_reset": ("reset_link", "/auth/password/reset"),
    "patreon_link_proof": ("patreon_link_proof_url", "/auth/patreon/link/confirm"),
    "email_credit_grant_notification": ("action_url", None),
}
_VOID = {"meta", "img", "br", "hr"}
_HIDDEN = re.compile(
    r"(?:display:none|visibility:(?:hidden|collapse)|content-visibility:hidden|"
    r"(?:max-)?(?:font-size|line-height|height|width|opacity):[+-]?(?:0+(?:\.0*)?|\.0+)"
    r"(?:[a-z]+|%)?(?:!important)?(?:;|$)|color:transparent|mso-hide:all|clip(?:-path)?:|"
    r"text-indent:-|position:(?:absolute|fixed)|transform:|filter:|pointer-events:none)"
)
_RESERVED = re.compile(r"(?:^|_)(?:password|token|secret|credential|proof|api_key|lookup_id|idempotency_key)(?:_|$)")


def _style(css):
    compact = re.sub(r"/\*.*?\*/|\s+", "", css.lower(), flags=re.S)
    if any(item in compact for item in ("url(", "@import", "expression(", "\\", "javascript:", "vbscript:")):
        raise EmailTemplateError("Unsupported email style")
    return bool(_HIDDEN.search(compact.replace("}", ";")))


class _Placement(HTMLParser):
    """Count only visible text nodes and nonempty anchors with an exact href."""

    def __init__(self, action):
        super().__init__(convert_charrefs=True)
        self.action = action
        self.stack = []
        self.visible = []
        self.links = 0
        self.direct_refs = 0
        self.in_action = False

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if len(fields) != len(attrs):
            raise EmailTemplateError("Duplicate HTML attribute")
        hidden = bool(self.stack and self.stack[-1][1])
        hidden |= tag in {"style", "head", "title"} or "hidden" in fields or "inert" in fields
        hidden |= any(str(fields.get(key, "")).strip() in {"0", "0%"} for key in ("width", "height"))
        hidden |= str(fields.get("aria-hidden")).lower() == "true" or _style(fields.get("style") or "")
        direct = bool(self.action and tag == "a" and fields.get("href") == self.action)
        if tag == "a" and any(name == "a" for name, _, _ in self.stack):
            raise EmailTemplateError("Nested email links")
        if direct and not hidden:
            self.direct_refs += 1
        if tag not in _VOID:
            self.stack.append((tag, hidden, direct))
            if direct:
                self.in_action = True

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag not in _VOID:
            if not self.stack or self.stack[-1][0] != tag:
                raise EmailTemplateError("Unbalanced email markup")
            if self.stack.pop()[2]:
                self.in_action = False

    def handle_data(self, data):
        if self.stack and self.stack[-1][0] == "style" and _style(data):
            raise EmailTemplateError("Stylesheets must not hide email actions")
        if self.stack and self.stack[-1][1]:
            return
        self.visible.append(data)
        if self.in_action and any(c.isalnum() for c in data):
            self.links += 1

    def inspect(self, html):
        self.feed(html)
        self.close()
        if self.stack:
            raise EmailTemplateError("Unbalanced email markup")
        if self.action and not self.links:
            raise EmailTemplateError("A visible link to the complete action is required")
        return " ".join(self.visible)


def _standalone(text, value):
    # Avoid embedding a credential in a redirect, a longer URL or arbitrary text.
    return bool(value and all(
        (i == 0 or text[i-1].isspace()) and (i+len(value) == len(text) or text[i+len(value)].isspace())
        for i in (m.start() for m in re.finditer(re.escape(value), text))
    ) and value in text)


def editor_rules(template):
    """Field-level placement hints. Parsing and the final render remain server-side."""
    from src.Util.email.templates import allowed_variables

    allowed = allowed_variables(template.code, template.allowed_variables)
    subject = set(allowed) - SENSITIVE_TEMPLATE_VARIABLES
    action = _ACTIONS.get(template.code, (None, None))[0]
    if action:
        subject.intersection_update({"app_name", "credits"})
    return {
        "subject_variables": sorted(subject),
        "direct_link": action,
        "both_bodies": sorted(set(template.required_variables) - {action}),
        "standalone_text": sorted(name for name in (action, "proof_token") if name in template.required_variables),
        "forbidden_body_variables": sorted(set(allowed) & {"lookup_id"}),
    }


def validate_layout(template):
    """Check actual HTML contexts with unique sentinels, never with credentials."""
    from src.Util.email.template_validation import validate_html_body

    code = template.code
    allowed = set(template.allowed_variables or ())
    required = set(template.required_variables)
    if code in TEMPLATES:
        builtin = TEMPLATES[code]
        if (template.purpose != builtin.purpose or not allowed <= ALLOWED_TEMPLATE_VARIABLES[code]
                or not set(builtin.required_variables) <= required):
            raise EmailTemplateError("Inconsistent built-in template contract")
    elif (template.purpose not in DYNAMIC_TEMPLATE_PURPOSES
          or any(name.lower() in SENSITIVE_TEMPLATE_VARIABLES or _RESERVED.search(name.lower()) for name in allowed)):
        raise EmailTemplateError("Dynamic template cannot accept identity secrets")
    fields = template_identifiers(template.subject_template)
    if fields & SENSITIVE_TEMPLATE_VARIABLES or (code in _ACTIONS and fields - {"app_name", "credits"}):
        raise EmailTemplateError("Unsupported variable in transactional subject")
    if any(c in template.subject_template for c in "\r\n\x00"):
        raise EmailTemplateError("Invalid transactional subject")
    validate_html_body(template.html_template)
    # The markers preserve field identity even when two values happen to be equal.
    markers = {name: secrets.token_hex(16) for name in required | {"lookup_id"}}
    html = Template(template.html_template).safe_substitute(markers)
    text = Template(template.text_template).safe_substitute(markers)
    action_name = _ACTIONS.get(code, (None, None))[0]
    action = markers.get(action_name)
    layout = _Placement(action)
    visible = layout.inspect(html)
    if action:
        if (not _standalone(text, action)
                or html.count(action) != layout.direct_refs + visible.count(action)
                or (action in visible and not _standalone(visible, action))):
            raise EmailTemplateError("Action must be a direct destination and a standalone plain-text URL")
    if markers["lookup_id"] in html + text:
        raise EmailTemplateError("Lookup identifiers must stay out of email content")
    for name in required - {action_name}:
        marker = markers[name]
        if marker not in visible or marker not in text:
            raise EmailTemplateError("Required content must appear in both visible bodies")
        if name == "proof_token" and (
            html.count(marker) != visible.count(marker)
            or not _standalone(visible, marker) or not _standalone(text, marker)
        ):
            raise EmailTemplateError("Proof code must be visible in both bodies")


def _check_action(url, path, *, delivery):
    from src.Util.email.route_support import allowed_delivery_base, allowed_link_origins, _normalize_origin, _http_links_allowed

    if any(c.isspace() or ord(c) < 32 or c in '\\<>"' for c in url):
        raise EmailTemplateError("Invalid email action URL")
    try:
        parts = urlsplit(url)
        origin = _normalize_origin(f"{parts.scheme}://{parts.netloc}")
    except ValueError:
        origin = None
    if not origin:
        raise EmailTemplateError("Invalid email action origin")
    if parts.scheme == "http":
        trusted = (allowed_delivery_base(url.split("?", 1)[0][:-len(path)]) if path
                   else origin in allowed_link_origins())
        if not _http_links_allowed() or not trusted:
            raise EmailTemplateError("Plain HTTP requires an explicit test origin")
    if path is None:
        return None
    if not parts.path.endswith(path) or parts.fragment or not re.fullmatch(r"token=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", parts.query):
        raise EmailTemplateError("Invalid email action path or token")
    if delivery and not allowed_delivery_base(url.split("?", 1)[0][:-len(path)]):
        raise EmailTemplateError("Untrusted email action origin")
    return parts.query[6:]


def validate_rendered(template, variables, subject, html, text, *, delivery):
    from src.Util.email.template_validation import validate_html_body

    if (not subject.strip() or len(subject) > 255 or any(ord(c) < 32 or ord(c) == 127 for c in subject)
            or not text.strip() or not html.strip()):
        raise EmailTemplateError("Invalid rendered email content")
    code = template.code
    validate_html_body(html, resolved_dynamic=code not in TEMPLATES)
    action_name, path = _ACTIONS.get(code, (None, None))
    action = variables.get(action_name)
    visible = _Placement(action).inspect(html)
    if action:
        token = _check_action(action, path, delivery=delivery)
        if not _standalone(text, action) or action in subject or (token and token in subject):
            raise EmailTemplateError("Invalid rendered action placement")
        if code == "patreon_link_proof":
            if (variables["proof_token"] != token or not _standalone(visible.replace(action, ""), token)
                    or not _standalone(text.replace(action, ""), token)):
                raise EmailTemplateError("Patreon action and proof must match")
    for name in set(template.required_variables) - {action_name}:
        if variables[name] not in text or variables[name] not in visible:
            raise EmailTemplateError("Missing rendered business content")
